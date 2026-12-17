import {
  MongoClient,
  MongoClientOptions,
  Db,
} from "mongodb";

import { config } from "../../config";

export interface MongoConnectionBudget {
  concurrency: number;
  maxPoolSize: number;
  minPoolSize: number;
  monitoringSocketsPerProcess: number;
  workerProcesses: number;
  workerMaxPoolSize: number;
  minTotalConnections: number;
  maxTotalConnections: number;
  budgetLimit?: number;
  withinBudget: boolean;
}

export function calculateMongoConnectionBudget(params: {
  concurrency: number;
  maxPoolSize: number;
  minPoolSize: number;
  monitoringSocketsPerProcess?: number;
  workerProcesses?: number;
  workerMaxPoolSize?: number;
  budgetLimit?: number;
}): MongoConnectionBudget {
  if (!Number.isInteger(params.concurrency) || params.concurrency < 1) {
    throw new Error(`Invalid concurrency: ${params.concurrency}`);
  }
  if (!Number.isInteger(params.maxPoolSize) || params.maxPoolSize < 1 || params.maxPoolSize > 100) {
    throw new Error(`Invalid maxPoolSize: ${params.maxPoolSize}`);
  }
  if (!Number.isInteger(params.minPoolSize) || params.minPoolSize < 0 || params.minPoolSize > params.maxPoolSize) {
    throw new Error(`Invalid minPoolSize: ${params.minPoolSize} (must be <= maxPoolSize ${params.maxPoolSize})`);
  }
  const monitoringSocketsPerProcess = params.monitoringSocketsPerProcess ?? 2;
  const workerProcesses = params.workerProcesses ?? 0;
  const workerMaxPoolSize = params.workerMaxPoolSize ?? 2;
  if (!Number.isInteger(monitoringSocketsPerProcess) || monitoringSocketsPerProcess < 0) {
    throw new Error(`Invalid monitoringSocketsPerProcess: ${monitoringSocketsPerProcess}`);
  }
  if (!Number.isInteger(workerProcesses) || workerProcesses < 0) {
    throw new Error(`Invalid workerProcesses: ${workerProcesses}`);
  }
  if (!Number.isInteger(workerMaxPoolSize) || workerMaxPoolSize < 1) {
    throw new Error(`Invalid workerMaxPoolSize: ${workerMaxPoolSize}`);
  }

  const minTotalConnections =
    params.concurrency * (params.minPoolSize + monitoringSocketsPerProcess) +
    workerProcesses * (1 + monitoringSocketsPerProcess);
  const maxTotalConnections =
    params.concurrency * (params.maxPoolSize + monitoringSocketsPerProcess) +
    workerProcesses * (workerMaxPoolSize + monitoringSocketsPerProcess);
  const withinBudget = params.budgetLimit === undefined ? true : maxTotalConnections <= params.budgetLimit;
  return {
    concurrency: params.concurrency,
    maxPoolSize: params.maxPoolSize,
    minPoolSize: params.minPoolSize,
    monitoringSocketsPerProcess,
    workerProcesses,
    workerMaxPoolSize,
    minTotalConnections,
    maxTotalConnections,
    budgetLimit: params.budgetLimit,
    withinBudget,
  };
}

export function resolveMongoPoolOptions(): MongoClientOptions {
  const maxPoolSize = config.mongo.maxPoolSize;
  const minPoolSize = config.mongo.minPoolSize;
  const concurrency = config.mongo.lambdaReservedConcurrency;
  const budgetLimit = config.mongo.connectionBudgetLimit;
  if (concurrency !== undefined && budgetLimit !== undefined) {
    const budget = calculateMongoConnectionBudget({ concurrency, maxPoolSize, minPoolSize, budgetLimit });
    if (!budget.withinBudget) {
      throw new Error(
        `[MONGO] Deployment connection budget exceeded: ${budget.maxTotalConnections} > ${budgetLimit} ` +
          `(concurrency=${concurrency} * maxPoolSize=${maxPoolSize})`
      );
    }
  }
  return {
    maxPoolSize,
    minPoolSize,
    serverSelectionTimeoutMS: config.mongo.serverSelectionTimeoutMS,
    socketTimeoutMS: config.mongo.socketTimeoutMS,
    maxIdleTimeMS: config.mongo.maxIdleTimeMS,
  };
}

const mongoOptions: MongoClientOptions = resolveMongoPoolOptions();

let client = new MongoClient(config.mongo.uri, mongoOptions);
export const database: Db = new Proxy({} as Db, {
  get: (_, prop) => {
    if (testDbOverride) {
      const val = (testDbOverride as any)[prop];
      return typeof val === "function" ? val.bind(testDbOverride) : val;
    }
    const activeDb = client.db();
    const val = (activeDb as any)[prop];
    return typeof val === "function" ? val.bind(activeDb) : val;
  },
});

let db: Db | null = null;
let connectPromise: Promise<Db> | null = null;
let testDbOverride: Db | null = null;

export function setTestDbOverride(mock: Db | null): void {
  testDbOverride = mock;
}

function setupClientListeners(c: MongoClient): void {
  c.on("close", () => {
    console.warn("[MONGO] Client connection closed. Resetting connection state.");
    db = null;
    connectPromise = null;
  });
  c.on("topologyClosed", () => {
    console.warn("[MONGO] Topology closed. Resetting connection state.");
    db = null;
    connectPromise = null;
  });
}

setupClientListeners(client);

// Initiate background connection, catching error and resetting db/connectPromise so getDb can retry cleanly
connectPromise = client.connect().then(() => {
  db = client.db();
  console.log("Mongo connected");
  return db;
}).catch((err) => {
  console.warn("Background Mongo connection attempt deferred:", err?.message || err);
  db = null;
  connectPromise = null;
  return null as any;
});

function getOrInitClient(): MongoClient {
  if ((client as any).topology?.isClosed?.()) {
    try {
      client.removeAllListeners();
    } catch {}
    client = new MongoClient(config.mongo.uri, mongoOptions);
    setupClientListeners(client);
    db = null;
    connectPromise = null;
  }
  return client;
}

export async function getDb(): Promise<Db> {
  if (testDbOverride) {
    return testDbOverride;
  }
  if (db && !(client as any).topology?.isClosed?.()) {
    return db;
  }

  const activeClient = getOrInitClient();

  if (!connectPromise) {
    connectPromise = activeClient.connect().then(() => {
      db = activeClient.db();
      console.log("Mongo connected");
      return db;
    }).catch((err) => {
      db = null;
      connectPromise = null;
      throw err;
    });
  }

  const result = await connectPromise;
  if (!result) {
    connectPromise = null;
    return getDb();
  }
  return result;
}

export { client };

process.on("SIGTERM", async () => {
  console.log("SIGTERM: closing MongoDB connection...");
  try {
    await client.close();
  } catch {}
  process.exit(0);
});

process.on("SIGINT", async () => {
  try {
    await client.close();
  } catch {}
  process.exit(0);
});

export async function closeDb(): Promise<void> {
  try {
    await client.close();
  } catch {}
  db = null;
  connectPromise = null;
}
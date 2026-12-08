import { isSuperAdmin, checkUserIsClientAdmin } from "../../../middleware/admin-auth";

export async function resolveUserRoleForClient(
    database: any,
    userDoc: any,
    clientId: string
): Promise<{ role: string; scopedClientId: string | null }> {
    if (!userDoc) {
        return { role: "user", scopedClientId: null };
    }

    if (isSuperAdmin(userDoc)) {
        return { role: "user", scopedClientId: null };
    }

    if (!clientId) {
        return { role: "user", scopedClientId: null };
    }

    const userIdStr = (userDoc.id || userDoc._id)?.toString();
    if (userIdStr && database) {
        const isClientAdmin = await checkUserIsClientAdmin(database, userDoc, userIdStr, clientId);
        if (isClientAdmin) {
            return { role: "admin", scopedClientId: clientId };
        }
    }

    return { role: "user", scopedClientId: null };
}

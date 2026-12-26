import { Suspense, lazy, type ReactNode } from 'react';
import { RouterProvider, createBrowserRouter, Navigate } from 'react-router-dom';
import { AdminRoute } from '@/components/AdminRoute';
import { Layout } from '@/components/Layout';
import { RouteLoader } from '@/components/RouteLoader';
import { ErrorBoundary } from '@/components/ErrorBoundary';
import { SignIn } from '@/src/features/authentication/SignIn';

const Register = lazy(() => import('@/src/features/registration/Register').then((module) => ({ default: module.Register })));
const VerifyEmail = lazy(() => import('@/src/features/registration/VerifyEmail').then((module) => ({ default: module.VerifyEmail })));
const CompleteRegistration = lazy(() =>
  import('@/src/features/registration/CompleteRegistration').then((module) => ({ default: module.CompleteRegistration }))
);
const TwoFactor = lazy(() => import('@/src/features/authentication/TwoFactor').then((module) => ({ default: module.TwoFactor })));
const ForgotPassword = lazy(() =>
  import('@/src/features/authentication/ForgotPassword').then((module) => ({ default: module.ForgotPassword }))
);
const ResetPassword = lazy(() =>
  import('@/src/features/authentication/ResetPassword').then((module) => ({ default: module.ResetPassword }))
);
const Consent = lazy(() => import('@/src/features/authentication/Consent').then((module) => ({ default: module.Consent })));
const AccountDashboard = lazy(() => import('@/src/features/accounts/AccountDashboard'));
const AccountProfile = lazy(() => import('@/src/features/accounts/AccountProfile'));
const AccountPrivacy = lazy(() => import('@/src/features/privacy/AccountPrivacy'));
const AccountData = lazy(() => import('@/src/features/accounts/AccountData'));
const AuthCallback = lazy(() =>
  import('@/src/features/authentication/AuthCallback').then((module) => ({ default: module.AuthCallback }))
);
const SignOut = lazy(() =>
  import('@/src/features/authentication/SignOut').then((module) => ({ default: module.SignOut }))
);
const NotFound = lazy(() =>
  import('@/src/features/NotFound').then((module) => ({ default: module.NotFound }))
);
const AdminDashboard = lazy(() =>
  import('@/src/features/admin/dashboard/AdminDashboard').then((module) => ({ default: module.AdminDashboard }))
);
const AdminClients = lazy(() =>
  import('@/src/features/admin/clients/AdminClients').then((module) => ({ default: module.AdminClients }))
);
const AdminLogs = lazy(() =>
  import('@/src/features/admin/logs/AdminLogs').then((module) => ({ default: module.AdminLogs }))
);
const AdminLogin = lazy(() =>
  import('@/src/features/admin/AdminLogin').then((module) => ({ default: module.AdminLogin }))
);
const AdminTwoFactor = lazy(() =>
  import('@/src/features/admin/AdminTwoFactor').then((module) => ({ default: module.AdminTwoFactor }))
);
const AdminSecurity = lazy(() =>
  import('@/src/features/admin/security/AdminSecurity').then((module) => ({ default: module.AdminSecurity }))
);
const DeveloperSetup = lazy(() =>
  import('@/src/features/admin/setup/DeveloperSetup').then((module) => ({ default: module.DeveloperSetup }))
);
const AdminLayout = lazy(() =>
  import('@/src/features/admin/AdminLayout').then((module) => ({ default: module.AdminLayout }))
);

const withSuspense = (node: ReactNode) => (
  <Suspense fallback={<RouteLoader />}>{node}</Suspense>
);

const withLayout = (node: ReactNode) => <Layout>{withSuspense(node)}</Layout>;
const router = createBrowserRouter([
 
  { path: '/', element: <Navigate to="/auth" replace /> },
  { path: '/auth', element: withLayout(<SignIn />) },
  { path: '/register', element: withLayout(<Register />) },
  { path: '/register/verify', element: withLayout(<VerifyEmail />) },
  { path: '/register/profile', element: withLayout(<CompleteRegistration />) },
  { path: '/two-factor', element: withLayout(<TwoFactor />) },
  { path: '/forgot-password', element: withLayout(<ForgotPassword />) },
  { path: '/reset-password', element: withLayout(<ResetPassword />) },
  { path: '/consent', element: withLayout(<Consent />) },
  { path: '/account', element: withLayout(<AccountDashboard />) },
  { path: '/account/profile', element: withLayout(<AccountProfile />) },
  { path: '/account/privacy', element: withLayout(<AccountPrivacy />) },
  { path: '/account/data', element: withLayout(<AccountData />) },
  { path: '/callback', element: withLayout(<AuthCallback />) },
  { path: '/signout', element: <SignOut /> },

  // ── Admin panel (role-gated) ───────────────────────────────────
  { path: '/admin/login', element: withSuspense(<AdminLogin />) },
  // 2FA code entry — no AdminRoute guard (user is mid-authentication)
  { path: '/admin/two-factor', element: withSuspense(<AdminTwoFactor />) },
  {
    path: '/admin',
    element: (
      <AdminRoute>
        {withSuspense(<AdminLayout />)}
      </AdminRoute>
    ),
    children: [
      { index: true, element: <AdminDashboard /> },
      { path: 'clients', element: <AdminClients /> },
      { path: 'logs', element: <AdminLogs /> },
      { path: 'security', element: <AdminSecurity /> },
      { path: 'setup', element: <DeveloperSetup /> },
    ],
  },
  { path: '*', element: withLayout(<NotFound />) },
]);

function App() {
  return (
    <ErrorBoundary>
      <RouterProvider router={router} />
    </ErrorBoundary>
  );
}

export default App;

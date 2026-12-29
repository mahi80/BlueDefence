// Pure policy for local (username + password) sign-in, kept free of Next.js imports so it can be unit-tested.
//
// Production must sign in through the bank's IdP (AEGIS_AUTH_MODE=oidc). Local accounts and the demo account
// are for development and labs. A production build (NODE_ENV=production) refuses local sign-in unless the
// operator sets AEGIS_ALLOW_LOCAL_AUTH=1 explicitly, so a pilot cannot reach production with demo credentials by accident.
export function localAuthPermitted(env: NodeJS.ProcessEnv = process.env): boolean {
  if (env.AEGIS_AUTH_MODE === "oidc") return false;
  if (env.NODE_ENV !== "production") return true;
  return env.AEGIS_ALLOW_LOCAL_AUTH === "1";
}

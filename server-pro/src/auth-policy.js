// Explicit operator-only test policy. Secure default; existing enrolled accounts
// keep their factor until they authenticate and disable it themselves.
export function passwordOnlyMode(env=process.env){
 const value=env.ABYSSCORE_PASSWORD_ONLY??'false';
 if(!['true','false'].includes(value))throw new Error('Invalid ABYSSCORE_PASSWORD_ONLY');
 return value==='true';
}

// Allow voluntary enrollment without reinstating mandatory admin MFA.
export function mfaSetupAllowed(env=process.env){
 const value=env.ABYSSCORE_OPTIONAL_MFA_SETUP??'false';
 if(!['true','false'].includes(value))throw new Error('Invalid ABYSSCORE_OPTIONAL_MFA_SETUP');
 return !passwordOnlyMode(env)||value==='true';
}

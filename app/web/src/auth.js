// Sign-in with Cognito's managed login: authorization code flow with PKCE.
// The access token lives in memory only. Nothing goes to localStorage, so a
// script injected into the page later can't read a stored token.
// Only the one-time PKCE verifier and state survive the redirect, in
// sessionStorage, and they are deleted as soon as they are used.

const VERIFIER_KEY = "pkce_verifier";
const STATE_KEY = "pkce_state";

function base64url(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function randomString(byteLength = 32) {
  return base64url(crypto.getRandomValues(new Uint8Array(byteLength)));
}

export async function challengeFor(verifier) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return base64url(digest);
}

export async function signIn(config) {
  const verifier = randomString(48);
  const state = randomString(16);
  sessionStorage.setItem(VERIFIER_KEY, verifier);
  sessionStorage.setItem(STATE_KEY, state);
  const params = new URLSearchParams({
    response_type: "code",
    client_id: config.clientId,
    redirect_uri: `${window.location.origin}/`,
    scope: "openid",
    state,
    code_challenge: await challengeFor(verifier),
    code_challenge_method: "S256",
  });
  window.location.assign(`https://${config.cognitoDomain}/oauth2/authorize?${params}`);
}

// Returns an access token if the URL holds a valid code, otherwise null.
export async function completeSignIn(config, url = new URL(window.location.href)) {
  const code = url.searchParams.get("code");
  if (!code) return null;
  const expectedState = sessionStorage.getItem(STATE_KEY);
  const verifier = sessionStorage.getItem(VERIFIER_KEY);
  sessionStorage.removeItem(STATE_KEY);
  sessionStorage.removeItem(VERIFIER_KEY);
  // Remove the code from the address bar and history either way.
  window.history.replaceState(null, "", "/");
  if (!expectedState || url.searchParams.get("state") !== expectedState || !verifier) {
    throw new Error("Sign-in response did not match this browser's request.");
  }
  const response = await fetch(`https://${config.cognitoDomain}/oauth2/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: config.clientId,
      code,
      redirect_uri: `${window.location.origin}/`,
      code_verifier: verifier,
    }),
  });
  if (!response.ok) throw new Error("Sign-in failed.");
  const tokens = await response.json();
  return tokens.access_token;
}

export function signOut(config) {
  const params = new URLSearchParams({ client_id: config.clientId, logout_uri: `${window.location.origin}/` });
  window.location.assign(`https://${config.cognitoDomain}/logout?${params}`);
}

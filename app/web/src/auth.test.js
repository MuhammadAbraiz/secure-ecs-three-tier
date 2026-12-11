import { beforeEach, describe, expect, it, vi } from "vitest";
import { challengeFor, completeSignIn, randomString } from "./auth.js";

const config = { cognitoDomain: "auth.example.com", clientId: "client" };

describe("PKCE", () => {
  it("matches the S256 example in RFC 7636, appendix B", async () => {
    expect(await challengeFor("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"))
      .toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  });

  it("makes URL-safe random strings that differ each time", () => {
    const a = randomString(), b = randomString();
    expect(a).not.toBe(b);
    expect(a).toMatch(/^[A-Za-z0-9_-]+$/);
  });
});

describe("completeSignIn", () => {
  beforeEach(() => {
    sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it("does nothing without a code", async () => {
    expect(await completeSignIn(config, new URL("https://app.example.com/"))).toBeNull();
  });

  it("refuses a response whose state this browser never sent (login CSRF)", async () => {
    sessionStorage.setItem("pkce_state", "mine");
    sessionStorage.setItem("pkce_verifier", "v");
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    await expect(completeSignIn(config, new URL("https://app.example.com/?code=c&state=theirs")))
      .rejects.toThrow();
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(sessionStorage.getItem("pkce_verifier")).toBeNull();
  });

  it("exchanges the code with the verifier and keeps the token out of storage", async () => {
    sessionStorage.setItem("pkce_state", "s");
    sessionStorage.setItem("pkce_verifier", "the-verifier");
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ access_token: "at", id_token: "it" }), { status: 200 }),
    );
    const token = await completeSignIn(config, new URL("https://app.example.com/?code=abc&state=s"));
    expect(token).toBe("at");
    const body = fetchSpy.mock.calls[0][1].body;
    expect(body.get("code_verifier")).toBe("the-verifier");
    expect(body.get("code")).toBe("abc");
    expect(JSON.stringify({ ...sessionStorage, ...localStorage })).not.toContain("at\"");
    expect(sessionStorage.length).toBe(0);
  });
});

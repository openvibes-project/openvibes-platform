import { afterEach, describe, expect, it, vi } from "vitest";
import { askKey, createKey, keyRefusal } from "./webauthn";

const buffer = (...bytes: number[]) => Uint8Array.from(bytes).buffer;

afterEach(() => vi.unstubAllGlobals());

describe("webauthn (#691)", () => {
  it("turns the server's base64url options into bytes and the answer back", async () => {
    let asked: PublicKeyCredentialCreationOptions | undefined;
    vi.stubGlobal("navigator", {
      credentials: {
        create: async ({ publicKey }: { publicKey: PublicKeyCredentialCreationOptions }) => {
          asked = publicKey;
          return {
            id: "-_8", rawId: buffer(0xfb, 0xff), type: "public-key",
            response: { attestationObject: buffer(1, 2, 3), clientDataJSON: buffer(0x7b, 0x7d), getTransports: () => ["usb"] },
            getClientExtensionResults: () => ({}),
          };
        },
      },
    });
    const answer = await createKey({ publicKey: { challenge: "-_8", user: { id: "AQI", name: "lee" }, excludeCredentials: [{ type: "public-key", id: "AA" }] } });
    const sent = asked as PublicKeyCredentialCreationOptions;
    const bytesOf = (b: BufferSource | undefined) => [...new Uint8Array(b as ArrayBuffer)];
    expect(bytesOf(sent.challenge)).toEqual([0xfb, 0xff]);
    expect(bytesOf(sent.user.id)).toEqual([1, 2]);
    expect(bytesOf(sent.excludeCredentials?.[0]?.id)).toEqual([0]);
    expect(answer).toEqual({
      id: "-_8", rawId: "-_8", type: "public-key",
      response: { attestationObject: "AQID", clientDataJSON: "e30", transports: ["usb"] },
      clientExtensionResults: {},
    });
  });

  it("answers a sign-in with the signature and no user handle", async () => {
    vi.stubGlobal("navigator", {
      credentials: {
        get: async () => ({
          id: "AA", rawId: buffer(0), type: "public-key",
          response: { authenticatorData: buffer(5), clientDataJSON: buffer(6), signature: buffer(7), userHandle: null },
          getClientExtensionResults: () => ({}),
        }),
      },
    });
    const answer = await askKey({ publicKey: { challenge: "AA", allowCredentials: [{ type: "public-key", id: "AA" }] } });
    expect(answer.response).toEqual({ authenticatorData: "BQ", clientDataJSON: "Bg", signature: "Bw", userHandle: null });
  });

  it("says in plain words why the browser stopped", () => {
    expect(keyRefusal(new DOMException("x", "NotAllowedError"))).toContain("cancelled");
    expect(keyRefusal(new DOMException("x", "InvalidStateError"))).toBe("That key is added already.");
    expect(keyRefusal(new Error("Too late"))).toBe("Too late");
  });
});

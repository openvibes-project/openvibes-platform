// Security keys and passkeys (#691): the server's WebAuthn options arrive as
// JSON with base64url bytes; the browser wants ArrayBuffers, and its answer
// goes back as JSON again. Written out rather than PublicKeyCredential's
// parse*FromJSON / toJSON, which older Safari lacks.

type Json = Record<string, unknown>;

function bytes(text: string): ArrayBuffer {
  const plain = atob(text.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(text.length / 4) * 4, "="));
  return Uint8Array.from(plain, (c) => c.charCodeAt(0)).buffer;
}

function text(buffer: ArrayBuffer | null): string | null {
  if (!buffer) return null;
  let plain = "";
  for (const b of new Uint8Array(buffer)) plain += String.fromCharCode(b);
  return btoa(plain).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const ids = (list: unknown) => (Array.isArray(list) ? list.map((c: Json) => ({ ...c, id: bytes(c.id as string) })) : undefined);

/** Whether this browser can use security keys and passkeys at all. */
export const keysSupported = () => typeof window !== "undefined" && typeof window.PublicKeyCredential === "function";

/** The browser's question for a new key: `options` is the server's `{ publicKey }`. */
export async function createKey(options: { publicKey: Json }): Promise<Json> {
  const o = options.publicKey;
  const publicKey = {
    ...o,
    challenge: bytes(o.challenge as string),
    user: { ...(o.user as Json), id: bytes((o.user as Json).id as string) },
    excludeCredentials: ids(o.excludeCredentials),
  } as unknown as PublicKeyCredentialCreationOptions;
  const made = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
  if (!made) throw new Error("No key was made.");
  const response = made.response as AuthenticatorAttestationResponse;
  return {
    id: made.id,
    rawId: text(made.rawId),
    type: made.type,
    response: {
      attestationObject: text(response.attestationObject),
      clientDataJSON: text(response.clientDataJSON),
      transports: response.getTransports?.() ?? [],
    },
    clientExtensionResults: made.getClientExtensionResults(),
  };
}

/** The browser's question to one of the person's keys. */
export async function askKey(options: { publicKey: Json }): Promise<Json> {
  const o = options.publicKey;
  const publicKey = { ...o, challenge: bytes(o.challenge as string), allowCredentials: ids(o.allowCredentials) } as unknown as PublicKeyCredentialRequestOptions;
  const used = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
  if (!used) throw new Error("No key answered.");
  const response = used.response as AuthenticatorAssertionResponse;
  return {
    id: used.id,
    rawId: text(used.rawId),
    type: used.type,
    response: {
      authenticatorData: text(response.authenticatorData),
      clientDataJSON: text(response.clientDataJSON),
      signature: text(response.signature),
      userHandle: text(response.userHandle),
    },
    clientExtensionResults: used.getClientExtensionResults(),
  };
}

/** Plain words for a browser that said no (cancelled, timed out, already added). */
export function keyRefusal(error: unknown): string {
  const name = error instanceof DOMException ? error.name : "";
  if (name === "NotAllowedError") return "The browser stopped: cancelled, or no key answered in time. Try again.";
  if (name === "InvalidStateError") return "That key is added already.";
  if (name === "SecurityError") return "This browser does not trust the console's address for keys. Open the console by its name.";
  return error instanceof Error ? error.message : "The key did not work. Try again.";
}

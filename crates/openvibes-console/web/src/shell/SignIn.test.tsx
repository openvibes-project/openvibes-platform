import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { SsoFailed, SsoOption } from "./SignIn";
import { CodeInput, KeyAdd, QrCode, RecoveryCodes } from "./TwoStep";

describe("SsoOption", () => {
  it("offers single sign-on below the password form, after or, only when it is on", () => {
    const on = renderToStaticMarkup(<SsoOption enabled />);
    expect(on).toContain('href="/auth/sso/start"');
    expect(on).toContain("Sign in with single sign-on");
    expect(on.indexOf(">or<")).toBeLessThan(on.indexOf("single sign-on"));
    expect(renderToStaticMarkup(<SsoOption enabled={false} />)).toBe("");
  });

  it("explains a failed attempt without saying why", () => {
    expect(renderToStaticMarkup(<SsoFailed failed />)).toContain("Single sign-on did not work");
    expect(renderToStaticMarkup(<SsoFailed failed={false} />)).toBe("");
  });
});

describe("two-step pieces", () => {
  it("shows a code as two groups of three digits", () => {
    const html = renderToStaticMarkup(<CodeInput value="48291" onChange={() => undefined} />);
    expect(html).toContain('value="482 91"');
    expect(html).toContain("one-time-code");
  });

  it("draws the QR code inline and lists the recovery codes once", () => {
    const qr = renderToStaticMarkup(<QrCode size={37} path="M4,4h1v1h-1z" />);
    expect(qr).toContain('viewBox="0 0 37 37"');
    expect(qr).toContain('width="148"');
    expect(qr).toContain('d="M4,4h1v1h-1z"');
    const codes = renderToStaticMarkup(<RecoveryCodes codes={["aaaaa-bbbbb", "ccccc-ddddd"]} onDone={() => undefined} />);
    expect(codes).toContain("aaaaa-bbbbb");
    expect(codes).toContain("Download as text");
    expect(codes).toContain("I have saved them");
  });

  it("asks a new key's name before the browser's part", () => {
    const html = renderToStaticMarkup(<KeyAdd add={async () => undefined} onCancel={() => undefined} />);
    expect(html).toContain("Give it a name you will recognise");
    expect(html).toContain('maxLength="64"');
    expect(html).toContain(">Add<");
  });
});

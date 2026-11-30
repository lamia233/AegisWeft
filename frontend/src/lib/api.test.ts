import { AxiosError, AxiosHeaders } from "axios";
import { errorMessage } from "./api";

const axErr = (status: number | null, data?: unknown) => {
  const e = new AxiosError("x");
  if (status) e.response = { status, data, statusText: "", headers: {}, config: { headers: new AxiosHeaders() } };
  return e;
};

describe("errorMessage", () => {
  it("uses structured API error messages", () => {
    expect(errorMessage(axErr(401, { error: { code: "invalid_credentials", message: "Invalid email or password" } }))).toBe("Invalid email or password");
  });
  it("explains unreachable backend", () => {
    expect(errorMessage(axErr(null))).toMatch(/Cannot reach/);
  });
  it("formats validation errors", () => {
    const msg = errorMessage(axErr(422, { error: { message: "Validation failed", details: { errors: [{ loc: ["body", "email"], msg: "bad" }] } } }));
    expect(msg).toBe("Validation failed: email bad");
  });
});

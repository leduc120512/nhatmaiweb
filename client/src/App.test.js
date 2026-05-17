import { render, screen } from "@testing-library/react";

jest.mock("./crypto", () => ({
  assertIdentityMatchesUser: jest.fn(),
  decryptAttachmentBlob: jest.fn(),
  decryptStoredMessage: jest.fn(),
  encryptMessageEnvelope: jest.fn(),
  getOrCreateIdentity: jest.fn(),
  getPublicKeyBundle: jest.fn(),
  loadIdentity: jest.fn()
}));

import App from "./App";

test("renders the authentication screen", () => {
  render(<App />);

  expect(screen.getByRole("heading", { name: /ứng dụng nhắn tin/i })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /log in/i })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /enter workspace/i })).toBeInTheDocument();
});

import { ed25519, x25519 } from "@noble/curves/ed25519.js";

import {
  loadIdentityRecord,
  loadTrustedPeerFingerprint,
  saveIdentityRecord,
  saveTrustedPeerFingerprint
} from "./keyStore";

const KEY_BUNDLE_VERSION = 1;
const PAYLOAD_VERSION = 1;
const ENVELOPE_VERSION = 1;
const MESSAGE_SCHEME = "x25519-hkdf-sha256-aes-256-gcm+ed25519";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function getSubtle() {
  const subtle = window.crypto?.subtle;

  if (!subtle) {
    throw new Error("Web Crypto API is not available.");
  }

  return subtle;
}

function bytesToBase64(bytes) {
  let binary = "";

  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });

  return btoa(binary);
}

function base64ToBytes(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);

  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }

  return bytes;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
}

function utf8Bytes(value) {
  return encoder.encode(String(value || ""));
}

function randomBytes(length) {
  return window.crypto.getRandomValues(new Uint8Array(length));
}

function normalizeUsername(username) {
  return String(username || "").trim().toLowerCase();
}

function isBase64Value(value) {
  if (typeof value !== "string" || !value.trim()) {
    return false;
  }

  try {
    return base64ToBytes(value).length > 0;
  } catch (error) {
    return false;
  }
}

export function getPublicKeyBundle(identityRecord) {
  return {
    version: Number(identityRecord.keyVersion || KEY_BUNDLE_VERSION),
    signingPublicKey: identityRecord.signingPublicKey,
    encryptionPublicKey: identityRecord.encryptionPublicKey,
    signature: identityRecord.keyBundleSignature,
    fingerprint: identityRecord.keyFingerprint
  };
}

function buildKeyBundlePayload({ username, signingPublicKey, encryptionPublicKey, version }) {
  return [
    "matcha-chat:key-bundle:v1",
    String(version || KEY_BUNDLE_VERSION),
    normalizeUsername(username),
    String(signingPublicKey || "").trim(),
    String(encryptionPublicKey || "").trim()
  ].join("\n");
}

function buildEnvelopeAad(envelope) {
  return [
    "matcha-chat:message-header:v1",
    String(envelope.version),
    String(envelope.scheme),
    String(envelope.senderId),
    String(envelope.recipientId),
    String(envelope.senderFingerprint),
    String(envelope.recipientFingerprint),
    String(envelope.senderEphemeralPublicKey),
    String(envelope.salt),
    String(envelope.nonce),
    String(envelope.recipientWrapNonce),
    String(envelope.recipientWrappedKey),
    String(envelope.senderWrapNonce),
    String(envelope.senderWrappedKey),
    String(envelope.sentAt)
  ].join("\n");
}

function buildEnvelopeSignaturePayload(envelope) {
  return [
    buildEnvelopeAad(envelope),
    String(envelope.ciphertext)
  ].join("\n");
}

async function sha256Hex(value) {
  const bytes =
    value instanceof Uint8Array
      ? value
      : value instanceof ArrayBuffer
        ? new Uint8Array(value)
        : utf8Bytes(value);
  const digest = await getSubtle().digest("SHA-256", bytes);

  return bytesToHex(new Uint8Array(digest));
}

async function hkdfSha256({ ikm, salt, info, length = 32 }) {
  const baseKey = await getSubtle().importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await getSubtle().deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info
    },
    baseKey,
    length * 8
  );

  return new Uint8Array(bits);
}

async function importAesKey(keyBytes, usages) {
  return getSubtle().importKey(
    "raw",
    keyBytes,
    {
      name: "AES-GCM"
    },
    false,
    usages
  );
}

async function aesGcmEncrypt({ keyBytes, iv, plaintext, aad }) {
  const key = await importAesKey(keyBytes, ["encrypt"]);
  const encrypted = await getSubtle().encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: aad
    },
    key,
    plaintext
  );

  return new Uint8Array(encrypted);
}

async function aesGcmDecrypt({ keyBytes, iv, ciphertext, aad }) {
  const key = await importAesKey(keyBytes, ["decrypt"]);
  const decrypted = await getSubtle().decrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: aad
    },
    key,
    ciphertext
  );

  return new Uint8Array(decrypted);
}

async function deriveWrapKey(sharedSecret, salt, role) {
  return hkdfSha256({
    ikm: sharedSecret,
    salt,
    info: utf8Bytes(`matcha-chat:${role}:wrap:v1`),
    length: 32
  });
}

async function deriveAttachmentKey(contentKey, salt, index) {
  return hkdfSha256({
    ikm: contentKey,
    salt,
    info: utf8Bytes(`matcha-chat:attachment:${index}:v1`),
    length: 32
  });
}

function normalizeEnvelope(rawValue) {
  if (typeof rawValue !== "string" || !rawValue.trim()) {
    return null;
  }

  let payload;

  try {
    payload = JSON.parse(rawValue);
  } catch (error) {
    return null;
  }

  if (!payload || typeof payload !== "object") {
    return null;
  }

  const normalized = {
    version: Number(payload.version || 0),
    scheme: String(payload.scheme || "").trim(),
    senderId: String(payload.senderId || "").trim(),
    recipientId: String(payload.recipientId || "").trim(),
    senderFingerprint: String(payload.senderFingerprint || "").trim().toLowerCase(),
    recipientFingerprint: String(payload.recipientFingerprint || "").trim().toLowerCase(),
    senderEphemeralPublicKey: String(payload.senderEphemeralPublicKey || "").trim(),
    salt: String(payload.salt || "").trim(),
    nonce: String(payload.nonce || "").trim(),
    recipientWrapNonce: String(payload.recipientWrapNonce || "").trim(),
    recipientWrappedKey: String(payload.recipientWrappedKey || "").trim(),
    senderWrapNonce: String(payload.senderWrapNonce || "").trim(),
    senderWrappedKey: String(payload.senderWrappedKey || "").trim(),
    ciphertext: String(payload.ciphertext || "").trim(),
    sentAt: String(payload.sentAt || "").trim(),
    signature: String(payload.signature || "").trim()
  };

  if (normalized.version !== ENVELOPE_VERSION || normalized.scheme !== MESSAGE_SCHEME) {
    return null;
  }

  const requiredFields = [
    "senderId",
    "recipientId",
    "senderFingerprint",
    "recipientFingerprint",
    "senderEphemeralPublicKey",
    "salt",
    "nonce",
    "recipientWrapNonce",
    "recipientWrappedKey",
    "senderWrapNonce",
    "senderWrappedKey",
    "ciphertext",
    "sentAt",
    "signature"
  ];

  if (requiredFields.some((field) => !normalized[field])) {
    return null;
  }

  if (
    !/^[a-f0-9]{64}$/i.test(normalized.senderFingerprint) ||
    !/^[a-f0-9]{64}$/i.test(normalized.recipientFingerprint)
  ) {
    return null;
  }

  const base64Fields = [
    "senderEphemeralPublicKey",
    "salt",
    "nonce",
    "recipientWrapNonce",
    "recipientWrappedKey",
    "senderWrapNonce",
    "senderWrappedKey",
    "ciphertext",
    "signature"
  ];

  if (base64Fields.some((field) => !isBase64Value(normalized[field]))) {
    return null;
  }

  return normalized;
}

async function normalizeVerifiedKeyBundle(username, keyBundle) {
  if (!keyBundle || typeof keyBundle !== "object") {
    throw new Error("Missing key bundle.");
  }

  const normalized = {
    version: Number(keyBundle.version || KEY_BUNDLE_VERSION),
    signingPublicKey: String(keyBundle.signingPublicKey || "").trim(),
    encryptionPublicKey: String(keyBundle.encryptionPublicKey || "").trim(),
    signature: String(keyBundle.signature || "").trim(),
    fingerprint: String(keyBundle.fingerprint || "").trim().toLowerCase()
  };

  if (
    normalized.version !== KEY_BUNDLE_VERSION ||
    !isBase64Value(normalized.signingPublicKey) ||
    !isBase64Value(normalized.encryptionPublicKey) ||
    !isBase64Value(normalized.signature)
  ) {
    throw new Error("Invalid key bundle.");
  }

  const payload = buildKeyBundlePayload({
    username,
    signingPublicKey: normalized.signingPublicKey,
    encryptionPublicKey: normalized.encryptionPublicKey,
    version: normalized.version
  });
  const computedFingerprint = await sha256Hex(payload);
  const signatureIsValid = ed25519.verify(
    base64ToBytes(normalized.signature),
    utf8Bytes(payload),
    base64ToBytes(normalized.signingPublicKey)
  );

  if (!signatureIsValid) {
    throw new Error("Key bundle signature verification failed.");
  }

  if (normalized.fingerprint && normalized.fingerprint !== computedFingerprint) {
    throw new Error("Key bundle fingerprint mismatch.");
  }

  return {
    ...normalized,
    fingerprint: computedFingerprint
  };
}

async function trustPeerBundle(accountUsername, user) {
  if (!user?.id || !user?.username || !user?.keyBundle) {
    throw new Error("Peer key bundle is unavailable.");
  }

  const verifiedBundle = await normalizeVerifiedKeyBundle(user.username, user.keyBundle);
  const trustedFingerprint = await loadTrustedPeerFingerprint(accountUsername, user.id);

  if (trustedFingerprint && trustedFingerprint !== verifiedBundle.fingerprint) {
    throw new Error(`Trusted key fingerprint mismatch for ${user.username}.`);
  }

  if (!trustedFingerprint) {
    await saveTrustedPeerFingerprint(accountUsername, user.id, verifiedBundle.fingerprint);
  }

  return verifiedBundle;
}

export async function getOrCreateIdentity(username) {
  const usernameLower = normalizeUsername(username);

  if (!usernameLower) {
    throw new Error("Username is required to load the device identity.");
  }

  const existingRecord = await loadIdentityRecord(usernameLower);

  if (existingRecord) {
    return existingRecord;
  }

  const signingKeys = ed25519.keygen();
  const encryptionKeys = x25519.keygen();
  const publicKeyBundle = {
    version: KEY_BUNDLE_VERSION,
    signingPublicKey: bytesToBase64(signingKeys.publicKey),
    encryptionPublicKey: bytesToBase64(encryptionKeys.publicKey)
  };
  const bundlePayload = buildKeyBundlePayload({
    username,
    ...publicKeyBundle
  });
  const keyBundleSignature = bytesToBase64(
    ed25519.sign(utf8Bytes(bundlePayload), signingKeys.secretKey)
  );
  const keyFingerprint = await sha256Hex(bundlePayload);
  const identityRecord = {
    usernameLower,
    keyVersion: KEY_BUNDLE_VERSION,
    signingPublicKey: publicKeyBundle.signingPublicKey,
    signingPrivateKey: bytesToBase64(signingKeys.secretKey),
    encryptionPublicKey: publicKeyBundle.encryptionPublicKey,
    encryptionPrivateKey: bytesToBase64(encryptionKeys.secretKey),
    keyBundleSignature,
    keyFingerprint,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };

  await saveIdentityRecord(identityRecord);

  return identityRecord;
}

export async function loadIdentity(username) {
  return loadIdentityRecord(normalizeUsername(username));
}

export async function assertIdentityMatchesUser(user, identityRecord) {
  if (!user?.username || !user?.keyBundle) {
    throw new Error("The server did not return a key bundle for this account.");
  }

  if (!identityRecord) {
    throw new Error("No local device identity exists for this account in this browser.");
  }

  const localBundle = getPublicKeyBundle(identityRecord);
  const verifiedServerBundle = await normalizeVerifiedKeyBundle(user.username, user.keyBundle);

  if (
    localBundle.signingPublicKey !== verifiedServerBundle.signingPublicKey ||
    localBundle.encryptionPublicKey !== verifiedServerBundle.encryptionPublicKey ||
    localBundle.signature !== verifiedServerBundle.signature ||
    localBundle.fingerprint !== verifiedServerBundle.fingerprint
  ) {
    throw new Error("The local device identity does not match the server key bundle.");
  }

  return {
    identityRecord,
    keyBundle: verifiedServerBundle
  };
}

export async function encryptMessageEnvelope({
  sender,
  recipient,
  senderIdentity,
  text,
  files,
  uploadEncryptedBlob
}) {
  const recipientBundle = await trustPeerBundle(sender.username, recipient);
  const senderBundle = getPublicKeyBundle(senderIdentity);
  const contentKey = randomBytes(32);
  const sessionSalt = randomBytes(32);
  const ephemeralKeys = x25519.keygen();
  const senderEphemeralPublicKey = bytesToBase64(ephemeralKeys.publicKey);

  const recipientWrapKey = await deriveWrapKey(
    x25519.getSharedSecret(
      ephemeralKeys.secretKey,
      base64ToBytes(recipientBundle.encryptionPublicKey)
    ),
    sessionSalt,
    "recipient"
  );
  const senderWrapKey = await deriveWrapKey(
    x25519.getSharedSecret(
      ephemeralKeys.secretKey,
      base64ToBytes(senderIdentity.encryptionPublicKey)
    ),
    sessionSalt,
    "sender"
  );
  const recipientWrapNonce = randomBytes(12);
  const senderWrapNonce = randomBytes(12);
  const wrappedKeyAad = utf8Bytes("matcha-chat:content-key-wrap:v1");
  const recipientWrappedKey = await aesGcmEncrypt({
    keyBytes: recipientWrapKey,
    iv: recipientWrapNonce,
    plaintext: contentKey,
    aad: wrappedKeyAad
  });
  const senderWrappedKey = await aesGcmEncrypt({
    keyBytes: senderWrapKey,
    iv: senderWrapNonce,
    plaintext: contentKey,
    aad: wrappedKeyAad
  });
  const attachmentDescriptors = [];
  const uploadRefs = [];

  for (let index = 0; index < files.length; index += 1) {
    const file = files[index];
    const attachmentKey = await deriveAttachmentKey(contentKey, sessionSalt, index);
    const attachmentNonce = randomBytes(12);
    const plaintextBytes = new Uint8Array(await file.arrayBuffer());
    const ciphertextBytes = await aesGcmEncrypt({
      keyBytes: attachmentKey,
      iv: attachmentNonce,
      plaintext: plaintextBytes,
      aad: utf8Bytes(`matcha-chat:attachment:${index}:v1`)
    });
    const encryptedBlob = new Blob([ciphertextBytes], {
      type: "application/octet-stream"
    });
    const ciphertextDigest = await sha256Hex(ciphertextBytes);
    const uploadRef = await uploadEncryptedBlob({
      file: encryptedBlob,
      index,
      sha256: ciphertextDigest
    });

    uploadRefs.push({
      ...uploadRef,
      sha256: ciphertextDigest
    });
    attachmentDescriptors.push({
      id: uploadRef.id,
      url: uploadRef.url,
      index,
      originalName: file.name,
      mimeType: file.type || "application/octet-stream",
      size: file.size,
      ciphertextSize: uploadRef.ciphertextSize,
      nonce: bytesToBase64(attachmentNonce),
      sha256: await sha256Hex(plaintextBytes),
      kind: file.type.startsWith("image/") ? "image" : "file"
    });
  }

  const payload = {
    version: PAYLOAD_VERSION,
    text: String(text || ""),
    attachments: attachmentDescriptors
  };
  const envelope = {
    version: ENVELOPE_VERSION,
    scheme: MESSAGE_SCHEME,
    senderId: sender.id,
    recipientId: recipient.id,
    senderFingerprint: senderBundle.fingerprint,
    recipientFingerprint: recipientBundle.fingerprint,
    senderEphemeralPublicKey,
    salt: bytesToBase64(sessionSalt),
    nonce: "",
    recipientWrapNonce: bytesToBase64(recipientWrapNonce),
    recipientWrappedKey: bytesToBase64(recipientWrappedKey),
    senderWrapNonce: bytesToBase64(senderWrapNonce),
    senderWrappedKey: bytesToBase64(senderWrappedKey),
    ciphertext: "",
    sentAt: new Date().toISOString()
  };
  const messageNonce = randomBytes(12);

  envelope.nonce = bytesToBase64(messageNonce);

  const ciphertext = await aesGcmEncrypt({
    keyBytes: contentKey,
    iv: messageNonce,
    plaintext: utf8Bytes(JSON.stringify(payload)),
    aad: utf8Bytes(buildEnvelopeAad(envelope))
  });

  envelope.ciphertext = bytesToBase64(ciphertext);

  const signature = ed25519.sign(
    utf8Bytes(buildEnvelopeSignaturePayload(envelope)),
    base64ToBytes(senderIdentity.signingPrivateKey)
  );

  return {
    content: JSON.stringify({
      ...envelope,
      signature: bytesToBase64(signature)
    }),
    uploads: uploadRefs,
    preview: {
      text: payload.text,
      attachments: attachmentDescriptors.map((attachment) => ({
        ...attachment
      }))
    }
  };
}

export async function decryptStoredMessage({
  message,
  currentUser,
  currentIdentity
}) {
  const envelope = normalizeEnvelope(message?.content);

  if (!envelope) {
    return {
      ...message,
      content: message?.content || "",
      attachments: [],
      integrityState: "invalid-envelope"
    };
  }

  const localBundle = getPublicKeyBundle(currentIdentity);
  const senderIsCurrentUser = message.sender.id === currentUser.id;
  const senderBundle = senderIsCurrentUser
    ? localBundle
    : await trustPeerBundle(currentUser.username, message.sender);
  const recipientBundle = message.recipient.id === currentUser.id
    ? localBundle
    : await trustPeerBundle(currentUser.username, message.recipient);

  if (
    envelope.senderId !== message.sender.id ||
    envelope.recipientId !== message.recipient.id ||
    envelope.senderFingerprint !== senderBundle.fingerprint ||
    envelope.recipientFingerprint !== recipientBundle.fingerprint
  ) {
    throw new Error("Message envelope metadata does not match the authenticated participants.");
  }

  const signatureIsValid = ed25519.verify(
    base64ToBytes(envelope.signature),
    utf8Bytes(buildEnvelopeSignaturePayload({
      ...envelope
    })),
    base64ToBytes(senderBundle.signingPublicKey)
  );

  if (!signatureIsValid) {
    throw new Error("Message signature verification failed.");
  }

  const wrapRole = senderIsCurrentUser ? "sender" : "recipient";
  const wrappedKey = senderIsCurrentUser
    ? envelope.senderWrappedKey
    : envelope.recipientWrappedKey;
  const wrapNonce = senderIsCurrentUser
    ? envelope.senderWrapNonce
    : envelope.recipientWrapNonce;
  const wrapKey = await deriveWrapKey(
    x25519.getSharedSecret(
      base64ToBytes(currentIdentity.encryptionPrivateKey),
      base64ToBytes(envelope.senderEphemeralPublicKey)
    ),
    base64ToBytes(envelope.salt),
    wrapRole
  );
  const contentKey = await aesGcmDecrypt({
    keyBytes: wrapKey,
    iv: base64ToBytes(wrapNonce),
    ciphertext: base64ToBytes(wrappedKey),
    aad: utf8Bytes("matcha-chat:content-key-wrap:v1")
  });
  const payloadBytes = await aesGcmDecrypt({
    keyBytes: contentKey,
    iv: base64ToBytes(envelope.nonce),
    ciphertext: base64ToBytes(envelope.ciphertext),
    aad: utf8Bytes(buildEnvelopeAad({
      ...envelope,
      ciphertext: envelope.ciphertext
    }))
  });
  const payload = JSON.parse(decoder.decode(payloadBytes));
  const attachments = await Promise.all(
    (Array.isArray(payload.attachments) ? payload.attachments : []).map(async (attachment, index) => {
      const attachmentKey = await deriveAttachmentKey(
        contentKey,
        base64ToBytes(envelope.salt),
        Number.isFinite(attachment.index) ? attachment.index : index
      );

      return {
        id: String(attachment.id || ""),
        url: String(attachment.url || ""),
        index: Number.isFinite(attachment.index) ? attachment.index : index,
        originalName: String(attachment.originalName || "attachment"),
        mimeType: String(attachment.mimeType || "application/octet-stream"),
        size: Number(attachment.size || 0),
        ciphertextSize: Number(attachment.ciphertextSize || 0),
        nonce: String(attachment.nonce || ""),
        sha256: String(attachment.sha256 || "").toLowerCase(),
        kind: attachment.kind === "image" ? "image" : "file",
        keyMaterial: bytesToBase64(attachmentKey)
      };
    })
  );

  return {
    ...message,
    content: typeof payload.text === "string" ? payload.text : "",
    attachments,
    integrityState: "verified"
  };
}

export async function decryptAttachmentBlob(attachment, encryptedBuffer) {
  const plaintextBytes = await aesGcmDecrypt({
    keyBytes: base64ToBytes(attachment.keyMaterial),
    iv: base64ToBytes(attachment.nonce),
    ciphertext: new Uint8Array(encryptedBuffer),
    aad: utf8Bytes(`matcha-chat:attachment:${attachment.index}:v1`)
  });
  const digest = await sha256Hex(plaintextBytes);

  if (attachment.sha256 && digest !== attachment.sha256) {
    throw new Error("Attachment integrity verification failed.");
  }

  return new Blob([plaintextBytes], {
    type: attachment.mimeType || "application/octet-stream"
  });
}

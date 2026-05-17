let privateKey, sharedKey;

async function generateKeys() {
  const keys = await crypto.subtle.generateKey(
    { name:"ECDH", namedCurve:"P-256" },
    true,
    ["deriveKey"]
  );

  privateKey = keys.privateKey;

  const pub = await crypto.subtle.exportKey("raw", keys.publicKey);
  return Array.from(new Uint8Array(pub));
}

async function deriveKey(publicKeyArray) {
  const pubKey = await crypto.subtle.importKey(
    "raw",
    new Uint8Array(publicKeyArray),
    { name:"ECDH", namedCurve:"P-256" },
    true,
    []
  );

  sharedKey = await crypto.subtle.deriveKey(
    { name:"ECDH", public: pubKey },
    privateKey,
    { name:"AES-GCM", length:256 },
    false,
    ["encrypt","decrypt"]
  );
}

async function encrypt(text) {
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const encrypted = await crypto.subtle.encrypt(
    { name:"AES-GCM", iv },
    sharedKey,
    new TextEncoder().encode(text)
  );

  return {
    iv: Array.from(iv),
    data: Array.from(new Uint8Array(encrypted))
  };
}

async function decrypt(payload) {
  const d = await crypto.subtle.decrypt(
    { name:"AES-GCM", iv:new Uint8Array(payload.iv) },
    sharedKey,
    new Uint8Array(payload.data)
  );

  return new TextDecoder().decode(d);
}
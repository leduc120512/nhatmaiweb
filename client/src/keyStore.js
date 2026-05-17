const DATABASE_NAME = "matcha-chat-e2ee";
const DATABASE_VERSION = 1;
const IDENTITY_STORE = "identities";
const TRUST_STORE = "trustedPeers";

function getIndexedDb() {
  if (typeof window === "undefined" || !window.indexedDB) {
    throw new Error("IndexedDB is not available in this browser.");
  }

  return window.indexedDB;
}

function openDatabase() {
  return new Promise((resolve, reject) => {
    const request = getIndexedDb().open(DATABASE_NAME, DATABASE_VERSION);

    request.onupgradeneeded = () => {
      const database = request.result;

      if (!database.objectStoreNames.contains(IDENTITY_STORE)) {
        database.createObjectStore(IDENTITY_STORE, {
          keyPath: "usernameLower"
        });
      }

      if (!database.objectStoreNames.contains(TRUST_STORE)) {
        database.createObjectStore(TRUST_STORE, {
          keyPath: "id"
        });
      }
    };

    request.onsuccess = () => {
      resolve(request.result);
    };

    request.onerror = () => {
      reject(request.error || new Error("Failed to open IndexedDB."));
    };
  });
}

async function withStore(storeName, mode, executor) {
  const database = await openDatabase();

  return new Promise((resolve, reject) => {
    const transaction = database.transaction(storeName, mode);
    const store = transaction.objectStore(storeName);

    transaction.oncomplete = () => {
      database.close();
    };

    transaction.onerror = () => {
      reject(transaction.error || new Error("IndexedDB transaction failed."));
      database.close();
    };

    transaction.onabort = () => {
      reject(transaction.error || new Error("IndexedDB transaction was aborted."));
      database.close();
    };

    Promise.resolve(executor(store)).then(resolve).catch(reject);
  });
}

function normalizeUsername(username) {
  return String(username || "").trim().toLowerCase();
}

function buildTrustRecordId(accountUsername, peerUserId) {
  return `${normalizeUsername(accountUsername)}:${String(peerUserId || "").trim()}`;
}

export async function loadIdentityRecord(username) {
  const usernameLower = normalizeUsername(username);

  if (!usernameLower) {
    return null;
  }

  return withStore(IDENTITY_STORE, "readonly", (store) =>
    new Promise((resolve, reject) => {
      const request = store.get(usernameLower);

      request.onsuccess = () => {
        resolve(request.result || null);
      };

      request.onerror = () => {
        reject(request.error || new Error("Failed to read the local identity."));
      };
    })
  );
}

export async function saveIdentityRecord(record) {
  return withStore(IDENTITY_STORE, "readwrite", (store) =>
    new Promise((resolve, reject) => {
      const request = store.put(record);

      request.onsuccess = () => {
        resolve(record);
      };

      request.onerror = () => {
        reject(request.error || new Error("Failed to save the local identity."));
      };
    })
  );
}

export async function loadTrustedPeerFingerprint(accountUsername, peerUserId) {
  const trustId = buildTrustRecordId(accountUsername, peerUserId);

  return withStore(TRUST_STORE, "readonly", (store) =>
    new Promise((resolve, reject) => {
      const request = store.get(trustId);

      request.onsuccess = () => {
        resolve(request.result?.fingerprint || null);
      };

      request.onerror = () => {
        reject(request.error || new Error("Failed to read trusted peer fingerprint."));
      };
    })
  );
}

export async function saveTrustedPeerFingerprint(accountUsername, peerUserId, fingerprint) {
  const record = {
    id: buildTrustRecordId(accountUsername, peerUserId),
    accountUsername: normalizeUsername(accountUsername),
    peerUserId: String(peerUserId || "").trim(),
    fingerprint: String(fingerprint || "").trim().toLowerCase(),
    updatedAt: new Date().toISOString()
  };

  return withStore(TRUST_STORE, "readwrite", (store) =>
    new Promise((resolve, reject) => {
      const request = store.put(record);

      request.onsuccess = () => {
        resolve(record);
      };

      request.onerror = () => {
        reject(request.error || new Error("Failed to save trusted peer fingerprint."));
      };
    })
  );
}

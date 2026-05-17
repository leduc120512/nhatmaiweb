import { useDeferredValue, useEffect, useEffectEvent, useRef, useState } from "react";
import { io } from "socket.io-client";

import "./App.css";
import { apiFetch, authFetch, fetchWithAuth, SOCKET_URL } from "./api";
import {
  assertIdentityMatchesUser,
  decryptAttachmentBlob,
  decryptStoredMessage,
  encryptMessageEnvelope,
  getOrCreateIdentity,
  loadIdentity,
  getPublicKeyBundle
} from "./crypto";

const TOKEN_STORAGE_KEY = "matcha_chat_token";
const USER_STORAGE_KEY = "matcha_chat_user";
const MAX_ATTACHMENTS = 5;
const IMAGE_EXTENSIONS = new Set(["jpg", "jpeg", "png", "gif", "webp"]);
const VIDEO_EXTENSIONS = new Set(["mp4", "webm"]);

function sortUsers(users) {
  return [...users].sort((left, right) => {
    if (left?.online !== right?.online) {
      return left?.online ? -1 : 1;
    }

    const nameA = left?.username || "";
    const nameB = right?.username || "";

    return nameA.localeCompare(nameB);
  });
}

function mergeUsers(currentUsers, incomingUsers) {
  const usersById = new Map(currentUsers.map((user) => [user.id, user]));

  incomingUsers.forEach((user) => {
    if (!user?.id) {
      return;
    }

    usersById.set(user.id, {
      ...usersById.get(user.id),
      ...user
    });
  });

  return sortUsers(Array.from(usersById.values()));
}

function mergeMessages(currentMessages, incomingMessages) {
  const messagesById = new Map(currentMessages.map((message) => [message.id, message]));

  incomingMessages.forEach((message) => {
    if (!message?.id) {
      return;
    }

    messagesById.set(message.id, {
      ...messagesById.get(message.id),
      ...message
    });
  });

  return Array.from(messagesById.values()).sort(
    (left, right) => new Date(left.createdAt) - new Date(right.createdAt)
  );
}

function upsertConversation(currentConversations, nextConversation) {
  const conversationsByUserId = new Map(
    currentConversations.map((conversation) => [conversation.user.id, conversation])
  );

  if (nextConversation?.user?.id) {
    conversationsByUserId.set(nextConversation.user.id, {
      ...conversationsByUserId.get(nextConversation.user.id),
      ...nextConversation,
      user: {
        ...conversationsByUserId.get(nextConversation.user.id)?.user,
        ...nextConversation.user
      }
    });
  }

  return Array.from(conversationsByUserId.values()).sort((left, right) => {
    const leftTimestamp = left.lastMessage?.createdAt
      ? new Date(left.lastMessage.createdAt).getTime()
      : 0;
    const rightTimestamp = right.lastMessage?.createdAt
      ? new Date(right.lastMessage.createdAt).getTime()
      : 0;

    return rightTimestamp - leftTimestamp;
  });
}

function formatTimestamp(value) {
  if (!value) {
    return "";
  }

  const date = new Date(value);
  const now = new Date();
  const sameDay = date.toDateString() === now.toDateString();

  return new Intl.DateTimeFormat(undefined, sameDay
    ? { hour: "numeric", minute: "2-digit" }
    : { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }).format(date);
}

function formatLastSeen(user) {
  if (!user?.lastSeen) {
    return "Offline";
  }

  if (user.online) {
    return "Online now";
  }

  return `Last active ${formatTimestamp(user.lastSeen)}`;
}

function formatFileSize(size) {
  if (!Number.isFinite(size) || size <= 0) {
    return "0 B";
  }

  const units = ["B", "KB", "MB", "GB"];
  let currentSize = size;
  let unitIndex = 0;

  while (currentSize >= 1024 && unitIndex < units.length - 1) {
    currentSize /= 1024;
    unitIndex += 1;
  }

  return `${currentSize.toFixed(currentSize >= 10 || unitIndex === 0 ? 0 : 1)} ${units[unitIndex]}`;
}

function findConversation(currentUserId, message) {
  if (!currentUserId || !message) {
    return null;
  }

  const otherUser =
    message.sender.id === currentUserId ? message.recipient : message.sender;

  return {
    user: otherUser,
    lastMessage: message
  };
}

function triggerBlobDownload(blob, fileName) {
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement("a");

  anchor.href = objectUrl;
  anchor.download = fileName;
  anchor.rel = "noreferrer";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();

  window.setTimeout(() => {
    URL.revokeObjectURL(objectUrl);
  }, 1000);
}

function getAttachmentKey(attachment) {
  if (attachment?.id) {
    return attachment.id;
  }

  return `${String(attachment?.url || "")}:${String(attachment?.index || 0)}`;
}

function getFileExtension(fileName) {
  const normalizedName = String(fileName || "").trim().toLowerCase();
  const parts = normalizedName.split(".");

  return parts.length > 1 ? parts.pop() : "";
}

function getAttachmentMediaType(attachment) {
  const extension = getFileExtension(attachment?.originalName);
  const mimeType = String(attachment?.mimeType || "").toLowerCase();

  if (IMAGE_EXTENSIONS.has(extension) || mimeType.startsWith("image/")) {
    return "image";
  }

  if (VIDEO_EXTENSIONS.has(extension) || mimeType.startsWith("video/")) {
    return "video";
  }

  return "file";
}

async function fetchDecryptedAttachment({ attachment, token }) {
  const encryptedBlob = await fetchWithAuth(attachment.url, token);

  return decryptAttachmentBlob(attachment, await encryptedBlob.arrayBuffer());
}

function SecureMediaAttachment({
  attachment,
  isBusy,
  onDownload,
  onMediaReady,
  token
}) {
  const mediaType = getAttachmentMediaType(attachment);
  const attachmentId = String(attachment?.id || "");
  const attachmentUrl = String(attachment?.url || "");
  const attachmentMimeType = String(attachment?.mimeType || "");
  const attachmentNonce = String(attachment?.nonce || "");
  const attachmentSha256 = String(attachment?.sha256 || "");
  const attachmentKeyMaterial = String(attachment?.keyMaterial || "");
  const attachmentName = String(attachment?.originalName || "attachment");
  const attachmentIndex = Number.isFinite(attachment?.index) ? attachment.index : 0;
  const attachmentSize = Number(attachment?.size || 0);
  const [previewUrl, setPreviewUrl] = useState("");
  const [previewLoading, setPreviewLoading] = useState(mediaType !== "file");
  const [previewError, setPreviewError] = useState("");

  useEffect(() => {
    if (mediaType === "file") {
      setPreviewUrl("");
      setPreviewLoading(false);
      setPreviewError("");
      return undefined;
    }

    if (!token || !attachmentUrl) {
      setPreviewUrl("");
      setPreviewLoading(false);
      setPreviewError("Preview unavailable.");
      return undefined;
    }

    let isCancelled = false;
    let objectUrl = "";

    setPreviewUrl("");
    setPreviewLoading(true);
    setPreviewError("");

    fetchDecryptedAttachment({
      attachment: {
        id: attachmentId,
        index: attachmentIndex,
        keyMaterial: attachmentKeyMaterial,
        mimeType: attachmentMimeType,
        nonce: attachmentNonce,
        sha256: attachmentSha256,
        url: attachmentUrl
      },
      token
    })
      .then((decryptedBlob) => {
        objectUrl = URL.createObjectURL(decryptedBlob);

        if (isCancelled) {
          URL.revokeObjectURL(objectUrl);
          return;
        }

        setPreviewUrl(objectUrl);
        setPreviewLoading(false);
      })
      .catch((error) => {
        if (!isCancelled) {
          setPreviewUrl("");
          setPreviewLoading(false);
          setPreviewError(error.message || "Preview unavailable.");
        }
      });

    return () => {
      isCancelled = true;

      if (objectUrl) {
        URL.revokeObjectURL(objectUrl);
      }
    };
  }, [
    attachmentId,
    attachmentIndex,
    attachmentKeyMaterial,
    attachmentMimeType,
    attachmentNonce,
    attachmentSha256,
    attachmentUrl,
    mediaType,
    token
  ]);

  if (mediaType !== "file" && previewUrl) {
    return (
      <div className={`media-attachment ${mediaType}`}>
        {mediaType === "image" ? (
          <img
            alt={attachmentName}
            className="media-preview"
            loading="lazy"
            onLoad={onMediaReady}
            src={previewUrl}
          />
        ) : (
          <video
            className="media-preview"
            controls
            onLoadedData={onMediaReady}
            preload="metadata"
            src={previewUrl}
          />
        )}

        <div className="attachment-meta-row">
          <div className="attachment-copy">
            <strong>{attachmentName}</strong>
            <span>{formatFileSize(attachmentSize)}</span>
          </div>

          <button
            className="attachment-action"
            onClick={onDownload}
            type="button"
          >
            {isBusy ? "Preparing..." : "Download"}
          </button>
        </div>
      </div>
    );
  }

  if (mediaType !== "file" && previewLoading) {
    return (
      <div className="media-attachment attachment-placeholder">
        <strong>{attachmentName}</strong>
        <span>Decrypting preview...</span>
      </div>
    );
  }

  return (
    <button
      className="file-attachment"
      onClick={onDownload}
      type="button"
    >
      <span className="attachment-copy">
        <strong>{attachmentName}</strong>
        <span>{formatFileSize(attachmentSize)}</span>
      </span>
      <span className="file-attachment-action">
        {isBusy
          ? "Preparing..."
          : mediaType !== "file" && previewError
            ? "Preview unavailable, download"
            : "Decrypt and download"}
      </span>
    </button>
  );
}

function App() {
  const [token, setToken] = useState(() => localStorage.getItem(TOKEN_STORAGE_KEY) || "");
  const [currentUser, setCurrentUser] = useState(() => {
    const rawUser = localStorage.getItem(USER_STORAGE_KEY);

    if (!rawUser) {
      return null;
    }

    try {
      return JSON.parse(rawUser);
    } catch (error) {
      localStorage.removeItem(USER_STORAGE_KEY);
      return null;
    }
  });
  const [authMode, setAuthMode] = useState("login");
  const [credentials, setCredentials] = useState({ username: "", password: "" });
  const [authError, setAuthError] = useState("");
  const [chatError, setChatError] = useState("");
  const [loadingSession, setLoadingSession] = useState(Boolean(token));
  const [authSubmitting, setAuthSubmitting] = useState(false);
  const [usersLoading, setUsersLoading] = useState(false);
  const [messagesLoading, setMessagesLoading] = useState(false);
  const [sendingMessage, setSendingMessage] = useState(false);
  const [identityRecord, setIdentityRecord] = useState(null);
  const [users, setUsers] = useState([]);
  const [conversations, setConversations] = useState([]);
  const [activeUserId, setActiveUserId] = useState("");
  const [messages, setMessages] = useState([]);
  const [searchTerm, setSearchTerm] = useState("");
  const [messageText, setMessageText] = useState("");
  const [pendingFiles, setPendingFiles] = useState([]);
  const [attachmentBusyId, setAttachmentBusyId] = useState("");

  const deferredSearchTerm = useDeferredValue(searchTerm);
  const socketRef = useRef(null);
  const messagesPanelRef = useRef(null);
  const currentUserRef = useRef(currentUser);
  const activeUserIdRef = useRef(activeUserId);
  const identityRef = useRef(identityRecord);

  useEffect(() => {
    currentUserRef.current = currentUser;
  }, [currentUser]);

  useEffect(() => {
    identityRef.current = identityRecord;
  }, [identityRecord]);

  const scrollMessagesToBottom = useEffectEvent((behavior = "smooth") => {
    const panel = messagesPanelRef.current;

    if (!panel) {
      return;
    }

    panel.scrollTo({
      top: panel.scrollHeight,
      behavior
    });
  });

  useEffect(() => {
    scrollMessagesToBottom(messages.length > 1 ? "smooth" : "auto");
  }, [activeUserId, messages, scrollMessagesToBottom]);

  async function resolveMessage(message) {
    if (!message?.content || !currentUserRef.current || !identityRef.current) {
      return message;
    }

    try {
      return await decryptStoredMessage({
        message,
        currentUser: currentUserRef.current,
        currentIdentity: identityRef.current
      });
    } catch (error) {
      return {
        ...message,
        content: "Cannot decrypt or verify this message.",
        attachments: [],
        integrityState: "failed"
      };
    }
  }

  useEffect(() => {
    if (!token) {
      setLoadingSession(false);
      setIdentityRecord(null);
      setCurrentUser(null);
      setUsers([]);
      setConversations([]);
      setMessages([]);
      setActiveUserId("");
      return;
    }

    let isCancelled = false;

    setLoadingSession(true);
    setAuthError("");

    authFetch("/me", { token })
      .then(async (response) => {
        if (isCancelled) {
          return;
        }

        const nextIdentity = await loadIdentity(response.user.username);

        await assertIdentityMatchesUser(response.user, nextIdentity);

        if (isCancelled) {
          return;
        }

        persistSession(response.user, token, nextIdentity);
      })
      .catch((error) => {
        if (!isCancelled) {
          clearSession();
          setAuthError(error.message);
        }
      })
      .finally(() => {
        if (!isCancelled) {
          setLoadingSession(false);
        }
      });

    return () => {
      isCancelled = true;
    };
  }, [token]);

  useEffect(() => {
    if (!token || !currentUser || !identityRecord) {
      return undefined;
    }

    const socket = io(SOCKET_URL, {
      auth: { token },
      transports: ["websocket", "polling"]
    });

    socketRef.current = socket;

    socket.on("message:new", async (message) => {
      const activeId = activeUserIdRef.current;
      const selfId = currentUserRef.current?.id;
      const nextMessage = await resolveMessage(message);

      setUsers((previousUsers) =>
        mergeUsers(previousUsers, [message.sender, message.recipient])
      );

      if (
        nextMessage.sender.id === activeId ||
        nextMessage.recipient.id === activeId
      ) {
        setMessages((previousMessages) => mergeMessages(previousMessages, [nextMessage]));
      }

      const nextConversation = findConversation(selfId, nextMessage);

      if (nextConversation) {
        setConversations((previousConversations) =>
          upsertConversation(previousConversations, nextConversation)
        );
      }
    });

    socket.on("presence:update", (presence) => {
      setUsers((previousUsers) =>
        mergeUsers(previousUsers, [{
          id: presence.userId,
          online: presence.online,
          lastSeen: presence.lastSeen
        }])
      );

      setConversations((previousConversations) =>
        previousConversations.map((conversation) =>
          conversation.user.id === presence.userId
            ? {
                ...conversation,
                user: {
                  ...conversation.user,
                  online: presence.online,
                  lastSeen: presence.lastSeen
                }
              }
            : conversation
        )
      );
    });

    socket.on("connect_error", (error) => {
      if (error.message === "Unauthorized") {
        clearSession();
        setAuthError("Your session expired. Please sign in again.");
        return;
      }

      setChatError("Realtime connection failed.");
    });

    return () => {
      socket.disconnect();
      socketRef.current = null;
    };
  }, [token, currentUser, identityRecord]);

  useEffect(() => {
    activeUserIdRef.current = activeUserId;
  }, [activeUserId]);

  useEffect(() => {
  if (!token || !currentUser || !deferredSearchTerm.trim()) {
    return;
  }

  let isCancelled = false;

  setUsersLoading(true);

  apiFetch(`/users?q=${encodeURIComponent(deferredSearchTerm)}`, {
      token
    })
      .then((response) => {
        if (isCancelled) {
          return;
        }

        setUsers((previousUsers) => mergeUsers(previousUsers, response.users));
      })
      .catch((error) => {
        if (!isCancelled) {
          setChatError(error.message);
        }
      })
      .finally(() => {
        if (!isCancelled) {
          setUsersLoading(false);
        }
      });

    return () => {
      isCancelled = true;
    };
  }, [token, currentUser, deferredSearchTerm]);

  useEffect(() => {
    if (!token || !currentUser || !identityRecord) {
      return undefined;
    }

    let isCancelled = false;

    apiFetch("/conversations", { token })
      .then(async (response) => {
        if (isCancelled) {
          return;
        }

        const nextConversations = await Promise.all(
          response.conversations.map(async (conversation) => ({
            ...conversation,
            lastMessage: conversation.lastMessage
              ? await resolveMessage(conversation.lastMessage)
              : conversation.lastMessage
          }))
        );

        if (isCancelled) {
          return;
        }

        setConversations((previousConversations) => {
          let mergedConversations = previousConversations;

          nextConversations.forEach((conversation) => {
            mergedConversations = upsertConversation(mergedConversations, conversation);
          });

          return mergedConversations;
        });
        setUsers((previousUsers) =>
          mergeUsers(previousUsers, nextConversations.map((conversation) => conversation.user))
        );
      })
      .catch((error) => {
        if (!isCancelled) {
          setChatError(error.message);
        }
      });

    return () => {
      isCancelled = true;
    };
  }, [token, currentUser, identityRecord]);

  useEffect(() => {
    if (!token || !activeUserId || !identityRecord) {
      setMessages([]);
      return undefined;
    }

    let isCancelled = false;

    setMessagesLoading(true);
    setChatError("");

    apiFetch(`/messages/${activeUserId}`, { token })
      .then(async (response) => {
        if (!isCancelled) {
          const nextMessages = await Promise.all(response.messages.map(resolveMessage));

          if (!isCancelled) {
            setMessages(nextMessages);
          }
        }
      })
      .catch((error) => {
        if (!isCancelled) {
          setChatError(error.message);
        }
      })
      .finally(() => {
        if (!isCancelled) {
          setMessagesLoading(false);
        }
      });

    return () => {
      isCancelled = true;
    };
  }, [token, activeUserId, identityRecord]);

  function persistSession(user, nextToken, nextIdentity = identityRef.current) {
    localStorage.setItem(TOKEN_STORAGE_KEY, nextToken);
    localStorage.setItem(USER_STORAGE_KEY, JSON.stringify(user));
    setToken(nextToken);
    setCurrentUser(user);
    setIdentityRecord(nextIdentity || null);
    setAuthError("");
  }

  function clearSession() {
    socketRef.current?.disconnect();
    localStorage.removeItem(TOKEN_STORAGE_KEY);
    localStorage.removeItem(USER_STORAGE_KEY);
    setToken("");
    setCurrentUser(null);
    setIdentityRecord(null);
    setCredentials({ username: "", password: "" });
    setAuthError("");
    setChatError("");
    setSearchTerm("");
    setMessageText("");
    setPendingFiles([]);
    setAttachmentBusyId("");
  }

  async function handleAuthSubmit(event) {
    event.preventDefault();

    if (authSubmitting) {
      return;
    }

    const username = credentials.username.trim();
    const password = credentials.password;

    if (!username || !password) {
      setAuthError("Username and password are required.");
      return;
    }

    setAuthSubmitting(true);
    setAuthError("");

    try {
      const nextIdentity = await getOrCreateIdentity(username);
      const response = await authFetch(`/${authMode}`, {
        method: "POST",
        body: {
          username,
          password,
          keyBundle: getPublicKeyBundle(nextIdentity)
        }
      });

      await assertIdentityMatchesUser(response.user, nextIdentity);

      persistSession(response.user, response.token, nextIdentity);
      setCredentials({ username: "", password: "" });
    } catch (error) {
      setAuthError(error.message);
    } finally {
      setAuthSubmitting(false);
    }
  }

  async function handleLogout() {
    if (token) {
      try {
        await authFetch("/logout", {
          method: "POST",
          token
        });
      } catch (error) {
        // The client still clears local state if the server is unavailable.
      }
    }

    clearSession();
  }

  async function handleSendMessage(event) {
    event.preventDefault();

    if (!token || !activeUserId || sendingMessage || !currentUser || !identityRecord) {
      return;
    }

    const trimmedText = messageText.trim();

    if (!trimmedText && pendingFiles.length === 0) {
      return;
    }

    setSendingMessage(true);
    setChatError("");

    try {
      const activeUser = users.find((user) => user.id === activeUserId) ||
        conversations.find((conversation) => conversation.user.id === activeUserId)?.user;
      let recipientUser = activeUser;
      
      if (!activeUser?.keyBundle) {
        const keyResponse = await apiFetch(`/users/${activeUserId}/keys`, { token });
        setUsers((previousUsers) => mergeUsers(previousUsers, [keyResponse.user]));
        recipientUser = keyResponse.user;
      }

      if (!recipientUser) {
        throw new Error("Recipient key bundle is unavailable.");
      }

      const encryptedMessage = await encryptMessageEnvelope({
        sender: currentUser,
        recipient: recipientUser,
        senderIdentity: identityRecord,
        text: trimmedText,
        files: pendingFiles,
        uploadEncryptedBlob: async ({ file, sha256 }) => {
          const formData = new FormData();
          formData.append("file", file, "ciphertext.bin");

          const response = await apiFetch("/uploads", {
            method: "POST",
            body: formData,
            token
          });

          return {
            ...response.upload,
            sha256
          };
        }
      });

      const response = await apiFetch("/messages", {
        method: "POST",
        token,
        body: {
          recipientId: activeUserId,
          content: encryptedMessage.content,
          uploads: encryptedMessage.uploads
        }
      });
      const nextMessage = await resolveMessage(response.message);

      setMessages((previousMessages) => mergeMessages(previousMessages, [nextMessage]));

      if (recipientUser) {
        setConversations((previousConversations) =>
          upsertConversation(previousConversations, {
            user: recipientUser,
            lastMessage: nextMessage
          })
        );
      }

      setMessageText("");
      setPendingFiles([]);
    } catch (error) {
      setChatError(error.message);
    } finally {
      setSendingMessage(false);
    }
  }

  function handlePendingFiles(event) {
    const files = Array.from(event.target.files || []);
    event.target.value = "";

    if (!files.length) {
      return;
    }

    setChatError("");
    setPendingFiles((previousFiles) => {
      const nextFiles = [...previousFiles, ...files].slice(0, MAX_ATTACHMENTS);

      if (files.length + previousFiles.length > MAX_ATTACHMENTS) {
        setChatError(`You can attach up to ${MAX_ATTACHMENTS} files per message.`);
      }

      return nextFiles;
    });
  }

  function removePendingFile(fileToRemove) {
    setPendingFiles((previousFiles) =>
      previousFiles.filter(
        (file) =>
          file.name !== fileToRemove.name || file.lastModified !== fileToRemove.lastModified
      )
    );
  }

  async function handleAttachmentDownload(attachment) {
    if (!token || !attachment?.url) {
      return;
    }

    const attachmentKey = getAttachmentKey(attachment);

    setAttachmentBusyId(attachmentKey);
    setChatError("");

    try {
      const decryptedBlob = await fetchDecryptedAttachment({
        attachment,
        token
      });

      triggerBlobDownload(decryptedBlob, attachment.originalName);
    } catch (error) {
      setChatError(error.message);
    } finally {
      setAttachmentBusyId("");
    }
  }

  function openConversation(user) {
    setActiveUserId(user.id);
    setChatError("");
    setUsers((previousUsers) => mergeUsers(previousUsers, [user]));
  }

  function handleComposerKeyDown(event) {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      handleSendMessage(event);
    }
  }

  const activeUser =
    users.find((user) => user.id === activeUserId) ||
    conversations.find((conversation) => conversation.user.id === activeUserId)?.user ||
    null;

 const searchableUsers = users.filter((user) => {
  if (!user || !user.username) return false;
  return user.username.toLowerCase().includes(searchTerm.trim().toLowerCase());
});
const combinedUsers = [
  ...conversations.map(c => c.user),
  ...searchableUsers
];

const uniqueUsers = Array.from(
  new Map(combinedUsers.map(u => [u.id, u])).values()
);
  if (loadingSession) {
    return (
      <div className="app-shell loading-shell">
        <div className="loading-card">
          <span className="loading-orb" />
          <p>Restoring your chat session...</p>
        </div>
      </div>
    );
  }

  if (!currentUser || !token) {
    return (
      <div className="app-shell auth-shell">
        <section className="auth-panel">
          <div className="auth-copy">
            <span className="eyebrow">Ứng dụng chat E2EE</span>
            <h1>ứng dụng nhắn tin và truyền tải tệp tin an toàn (E2EE)</h1>
          </div>

          <form className="auth-card" onSubmit={handleAuthSubmit}>
            <div className="auth-switch">
              <button
                className={authMode === "login" ? "active" : ""}
                onClick={() => {
                  setAuthMode("login");
                  setAuthError("");
                }}
                type="button"
              >
                Log in
              </button>
              <button
                className={authMode === "register" ? "active" : ""}
                onClick={() => {
                  setAuthMode("register");
                  setAuthError("");
                }}
                type="button"
              >
                Register
              </button>
            </div>

            <label htmlFor="username">Username</label>
            <input
              id="username"
              autoComplete="username"
              maxLength={24}
              minLength={3}
              onChange={(event) =>
                setCredentials((previousCredentials) => ({
                  ...previousCredentials,
                  username: event.target.value
                }))
              }
              placeholder="alex.smith"
              required
              value={credentials.username}
            />

            <label htmlFor="password">Password</label>
            <input
              id="password"
              autoComplete={authMode === "login" ? "current-password" : "new-password"}
              minLength={8}
              onChange={(event) =>
                setCredentials((previousCredentials) => ({
                  ...previousCredentials,
                  password: event.target.value
                }))
              }
              placeholder="At least 8 characters"
              required
              type="password"
              value={credentials.password}
            />

            {authError ? <p className="form-error">{authError}</p> : null}

            <button className="primary-button auth-submit" disabled={authSubmitting} type="submit">
              {authSubmitting
                ? "Working..."
                : authMode === "login"
                  ? "Enter workspace"
                  : "Create account"}
            </button>
          </form>
        </section>
      </div>
    );
  }

  return (
    <div className="app-shell chat-shell">
      <div className="chat-layout">
        <aside className="sidebar">
          <section className="sidebar-card profile-card">
            <div>
              <h2>{currentUser.username}</h2>
              <button className="ghost-button" onClick={handleLogout} type="button">
              Log out
            </button>
            </div>
          </section>

          <section className="sidebar-card search-card">
            <label className="search-label" htmlFor="user-search">
              Search users
            </label>
            <input
              id="user-search"
              onChange={(event) => setSearchTerm(event.target.value)}
              placeholder="Find teammates by username"
              value={searchTerm}
            />
            {usersLoading ? <span className="subtle-text">Refreshing directory...</span> : null}
          </section>

          <section className="sidebar-card list-card">
            <div className="section-heading">
              <h3>Recent chats</h3>
              <span>{conversations.length}</span>
            </div>

            <div className="list-stack">
              {uniqueUsers.length === 0 ? (
                <p className="empty-state">No users</p>
              ) : (
                uniqueUsers.map((user) => (
                  <button
                    className={`list-item ${user.id === activeUserId ? "selected" : ""}`}
                    key={user.id}
                    onClick={() => openConversation(user)}
                    type="button"
                  >
                    <div className="list-item-header">
                      <span className="user-row">
                        <span className={`status-dot ${user.online ? "online" : ""}`} />
                        {user.username}
                      </span>
                    </div>
                    <p>{formatLastSeen(user)}</p>
                  </button>
                ))
              )}
            </div>
          </section>

         
        </aside>

        <main className="chat-panel">
          {activeUser ? (
            <>
              <header className="chat-header">
                <div>
                  <h2>{activeUser.username}</h2>
                  <p>{formatLastSeen(activeUser)}</p>
                </div>
              </header>

              <section className="messages-panel" ref={messagesPanelRef}>
                {messagesLoading ? (
                  <div className="empty-chat">
                    <span className="loading-orb" />
                    <p>Loading conversation...</p>
                  </div>
                ) : messages.length === 0 ? (
                  <div className="empty-chat">
                    <p>No messages yet. Start with a text note or an attachment.</p>
                  </div>
                ) : (
                  messages.map((message) => {
                    const isOwnMessage = message.sender.id === currentUser.id;

                    return (
                      <article
                        className={`message-card ${isOwnMessage ? "mine" : "theirs"}`}
                        key={message.id}
                      >
                        <div className="message-meta">
                          <span>{isOwnMessage ? "You" : message.sender.username}</span>
                          <time>{formatTimestamp(message.createdAt)}</time>
                        </div>

                        {message.content ? (
                          <p className="message-text">{message.content}</p>
                        ) : null}

                        {message.integrityState && message.integrityState !== "verified" ? (
                          <p className="subtle-text">Signature or decryption validation failed.</p>
                        ) : null}

                        {message.attachments?.length ? (
                          <div className="attachment-grid">
                            {message.attachments.map((attachment) => {
                              const attachmentKey = getAttachmentKey(attachment);
                              const isBusy = attachmentBusyId === attachmentKey;

                              return (
                                <SecureMediaAttachment
                                  attachment={attachment}
                                  isBusy={isBusy}
                                  key={attachmentKey}
                                  onDownload={() => handleAttachmentDownload(attachment)}
                                  onMediaReady={() => scrollMessagesToBottom("smooth")}
                                  token={token}
                                />
                              );
                            })}
                          </div>
                        ) : null}
                      </article>
                    );
                  })
                )}
              </section>

              <form className="composer" onSubmit={handleSendMessage}>
                <textarea
                  onChange={(event) => setMessageText(event.target.value)}
                  onKeyDown={handleComposerKeyDown}
                  placeholder="Write a message. Shift + Enter adds a new line."
                  rows={1}
                  value={messageText}
                />

                <div className="composer-toolbar">
                  <label className="upload-button" htmlFor="file-picker">
                    Add files
                  </label>
                  <input
                    id="file-picker"
                    multiple
                    onChange={handlePendingFiles}
                    type="file"
                  />

                  <button className="primary-button" disabled={sendingMessage} type="submit">
                    {sendingMessage ? "Sending..." : "Send"}
                  </button>
                </div>

                {pendingFiles.length ? (
                  <div className="pending-files">
                    {pendingFiles.map((file) => (
                      <div className="pending-file" key={`${file.name}-${file.lastModified}`}>
                        <span>{file.name}</span>
                        <button
                          onClick={() => removePendingFile(file)}
                          type="button"
                        >
                          Remove
                        </button>
                      </div>
                    ))}
                  </div>
                ) : null}

                {chatError ? <p className="form-error composer-error">{chatError}</p> : null}
              </form>
            </>
          ) : (
            <section className="empty-chat idle-state">
              <span className="eyebrow">Ready to chat</span>
              <h2>Pick a user from the directory or reopen a recent conversation.</h2>
              <p>
                Presence, search, message history, file uploads, and realtime delivery
                are all connected now.
              </p>
            </section>
          )}
        </main>
      </div>
    </div>
  );
}

export default App;

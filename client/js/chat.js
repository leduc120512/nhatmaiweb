/* global io, generateKeys, deriveKey, encrypt, decrypt */
/* exported sendMessage, logout */

const socket = io("http://localhost:3000");

const usersDiv = document.getElementById("users");
const messages = document.getElementById("messages");
const msgInput = document.getElementById("msg");
const conversations = document.getElementById("conversations");
const me = document.getElementById("me");
const sendBtn = document.getElementById("sendBtn");
const fileInput = document.getElementById("fileInput");
const chatHeader = document.getElementById("chatHeader");

let username = localStorage.getItem("username");
let selectedUser = null; // 🔥 FIX

if (!username) window.location.href = "login.html";

me.innerText = username;

// INIT
(async () => {
  const pubKey = await generateKeys();

  socket.emit("register_socket", {
    username,
    publicKey: pubKey
  });

  loadUsers();
  loadConversations();
})();

// ================= USERS =================
function loadUsers() {
  socket.emit("get_users");
}

socket.on("user_list", users => {
  usersDiv.innerHTML = "";

  users.forEach(u => {
    if (u.username === username) return;

    const d = document.createElement("div");

    d.innerHTML = `
      ${u.username}
      <span style="color:${u.online ? "green" : "gray"}">●</span>
    `;

    d.style.cursor = "pointer";

    d.onclick = () => selectUser(u);

    usersDiv.appendChild(d);
  });
});

// ================= SELECT USER =================
async function selectUser(u) {
  selectedUser = u;

  chatHeader.innerText = "Đang chat với: " + u.username;

  if (u.publicKey) {
    await deriveKey(u.publicKey);
  }

  messages.innerHTML = "";

  socket.emit("load_messages", {
    user1: username,
    user2: u.username
  });
}

// ================= HISTORY =================
socket.on("chat_history", async msgs => {
  messages.innerHTML = "";

  for (let m of msgs) {
    if (m.type === "text") {
      const text = await decrypt(m.payload);
      addMsg(m.from === username ? "me" : "other", text);
    }

    if (m.type === "file") {
      addFile(m.from === username ? "me" : "other", m.payload);
    }
  }
});

function addMsg(type, text) {
  const d = document.createElement("div");
  d.className = "msg " + type;
  d.innerText = text;
  messages.appendChild(d);

  messages.scrollTop = messages.scrollHeight; // auto scroll 🔥
}
function addFile(type, fileData) {
  const d = document.createElement("div");
  d.className = "msg " + type;

  // 👉 nếu là ảnh
  if (fileData.type.startsWith("image")) {
    const img = document.createElement("img");
    img.src = fileData.fileUrl;
    img.style.maxWidth = "200px";
    img.style.borderRadius = "10px";

    d.appendChild(img);
  } else {
    // 👉 file khác (PDF)
    const a = document.createElement("a");
    a.href = fileData.fileUrl;
    a.innerText = "📄 Tải file";
    a.target = "_blank";

    d.appendChild(a);
  }

  messages.appendChild(d);
}

// ================= SEND =================
async function sendMessage() {
  if (!selectedUser) {
    alert("Chọn user trước!");
    return;
  }

  // 👉 gửi TEXT
  if (msgInput.value.trim()) {
    const text = msgInput.value;

    const encrypted = await encrypt(text);

    socket.emit("send_message", {
      from: username,
      to: selectedUser.username,
      type: "text",
      payload: encrypted
    });

    addMsg("me", text);
    msgInput.value = "";
  }

  // 👉 gửi FILE
  if (fileInput.files.length > 0) {
    const file = fileInput.files[0];

    const formData = new FormData();
    formData.append("file", file);

    const res = await fetch("http://localhost:3000/upload", {
      method: "POST",
      body: formData
    });

    const data = await res.json();

    socket.emit("send_message", {
      from: username,
      to: selectedUser.username,
      type: "file",
      payload: data
    });

    addFile("me", data);

    fileInput.value = "";
  }
}
// 👉 FIX BUTTON SEND
if (sendBtn) {
  sendBtn.addEventListener("click", sendMessage);
}

// 👉 ENTER để gửi
msgInput.addEventListener("keypress", e => {
  if (e.key === "Enter") sendMessage();
});

// ================= RECEIVE =================
socket.on("receive_message", async m => {
  if (!selectedUser) return;

  // chỉ hiển thị nếu đang chat đúng người
  if (m.from !== selectedUser.username) return;

  try {
    const text = await decrypt(m.payload);
    addMsg("other", text);
  } catch (e) {
    console.log("Decrypt lỗi:", e);
  }
});

// ================= LOGOUT =================
function logout() {
  localStorage.removeItem("username");
  window.location.href = "login.html";
}

// ================= CONVERSATIONS =================
async function loadConversations() {
  try {
    const res = await fetch(`http://localhost:3000/conversations/${username}`);
    const list = await res.json();

    conversations.innerHTML = "";

    list.forEach(u => {
      const d = document.createElement("div");

      d.innerText = u;
      d.style.cursor = "pointer";

      d.onclick = () => selectUser({ username: u });

      conversations.appendChild(d);
    });

  } catch (e) {
    console.log("Load conversations lỗi:", e);
  }
}
const API = "http://localhost:5000/api/auth";

function goRegister() {
  window.location.href = "register.html";
}

function goLogin() {
  window.location.href = "login.html";
}

// ===== REGISTER =====
async function register() {
  const username = document.getElementById("username").value;
  const password = document.getElementById("password").value;

  await fetch(API + "/register", {
    method: "POST",
    headers: {"Content-Type":"application/json"},
    body: JSON.stringify({ username, password })
  });

  alert("Registered!");
  goLogin();
}

// ===== LOGIN =====
async function login() {
  const username = document.getElementById("username").value;
  const password = document.getElementById("password").value;

  const res = await fetch(API + "/login", {
    method: "POST",
    headers: {"Content-Type":"application/json"},
    body: JSON.stringify({ username, password })
  });

  const data = await res.json();

  if (!data.success) return alert("Login failed");

  // lưu user
  localStorage.setItem("username", username);

  window.location.href = "chat.html";
}
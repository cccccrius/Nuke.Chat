(() => {
  "use strict";

  const MAX_FILE_BYTES = 35 * 1024 * 1024; // 35 Mo
  const MAX_NOTIF_LINES = 150;
  const BASE_TITLE = document.title || "Nuke.Chat — Messagerie LAN Chiffrée";
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  const state = {
    ws: null,
    selfId: null,
    selfName: "",
    ecdhKeyPair: null,
    publicJwk: null,
    users: new Map(),        // id -> { id, name, pubkey, pubkeyHash, sharedAesKey }
    rooms: new Map(),        // id -> { id, name, creator_id, is_general, members }
    roomKeys: new Map(),     // roomId -> CryptoKey (AES-GCM 256)
    sentKeys: new Set(),     // `${roomId}|${uid}|${pubkeyHash}`
    conversations: new Map(),// convId ('room:...' ou 'dm:...') -> [messages]
    unread: new Map(),       // convId -> count
    typingUsers: new Map(),  // convId -> Map(userId -> timeoutId)
    peers: new Map(),        // userId -> { pc, dc, ready }
    activeConv: "room:general",
    pendingFile: null,
    modalMode: "create",     // "create" | "invite"
    typingTimer: null,
    isTypingSent: false,
  };

  // --- Sélecteurs DOM ---
  const $ = (id) => document.getElementById(id);
  const loginScreen = $("login-screen");
  const appShell = $("app-shell");
  const loginForm = $("login-form");
  const usernameInput = $("username-input");
  const meBadge = $("me-badge");
  const notifConsole = $("notif-console");
  const usersList = $("users-list");
  const usersCount = $("users-count");
  const roomsList = $("rooms-list");
  const activeTitle = $("active-title");
  const peerFpBadge = $("peer-fp-badge");
  const activeSubtitle = $("active-subtitle");
  const messagesBox = $("messages-box");
  const typingIndicator = $("typing-indicator");
  const chatForm = $("chat-form");
  const msgInput = $("msg-input");
  const fileInput = $("file-input");
  const attachmentPreview = $("attachment-preview");
  const attachmentName = $("attachment-name");
  const removeAttachmentBtn = $("remove-attachment-btn");
  const newRoomBtn = $("new-room-btn");
  const inviteBtn = $("invite-btn");
  const leaveRoomBtn = $("leave-room-btn");
  const quitBtn = $("quit-btn");
  const fingerprintBtn = $("fingerprint-btn");
  const appLogo = $("app-logo");
  const themeToggleBtn = $("theme-toggle-btn");
  const faviconLink = $("favicon-link");

  const roomModal = $("room-modal");
  const modalTitle = $("modal-title");
  const modalRoomName = $("modal-room-name");
  const modalChecklist = $("modal-users-checklist");
  const modalCancelBtn = $("modal-cancel-btn");
  const modalConfirmBtn = $("modal-confirm-btn");

  const fpModal = $("fp-modal");
  const fpModalTitle = $("fp-modal-title");
  const fpModalHint = $("fp-modal-hint");
  const fpValue = $("fp-value");
  const fpCloseBtn = $("fp-close-btn");

  const aboutModal = $("about-modal");
  const aboutCloseBtn = $("about-close-btn");

  // --- Notifications onglet (pastille chiffrée clignotante) & Son ---
  const tabAlert = {
    baseHref: faviconLink ? faviconLink.href : "",
    baseImg: null,
    blinkTimer: null,
    blinkOn: false,
    audioCtx: null,
  };

  if (tabAlert.baseHref) {
    const img = new Image();
    img.onload = () => { tabAlert.baseImg = img; };
    img.src = tabAlert.baseHref;
  }

  function unlockAudio() {
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return;
      if (!tabAlert.audioCtx) tabAlert.audioCtx = new AudioCtx();
      if (tabAlert.audioCtx.state === "suspended") {
        tabAlert.audioCtx.resume();
      }
    } catch (_) {}
  }

  function playNotificationSound() {
    try {
      unlockAudio();
      const ctx = tabAlert.audioCtx;
      if (!ctx) return;

      const now = ctx.currentTime;
      const notes = [698.46, 880.0]; // Fa5 -> La5 (double carillon doux)
      notes.forEach((freq, i) => {
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = "sine";
        osc.frequency.setValueAtTime(freq, now + i * 0.13);

        gain.gain.setValueAtTime(0.0001, now + i * 0.13);
        gain.gain.exponentialRampToValueAtTime(0.16, now + i * 0.13 + 0.02);
        gain.gain.exponentialRampToValueAtTime(0.0001, now + i * 0.13 + 0.24);

        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(now + i * 0.13);
        osc.stop(now + i * 0.13 + 0.26);
      });
    } catch (_) {}
  }

  function buildBadgedFaviconUrl(count) {
    const size = 64;
    const canvas = document.createElement("canvas");
    canvas.width = size;
    canvas.height = size;
    const ctx = canvas.getContext("2d");
    if (!ctx) return tabAlert.baseHref;

    if (tabAlert.baseImg) {
      ctx.drawImage(tabAlert.baseImg, 0, 0, size, size);
    }

    const label = count > 99 ? "99+" : String(count);
    const badgeH = 30;
    const badgeW = label.length >= 3 ? 44 : label.length === 2 ? 36 : 30;
    const x = size - badgeW - 1;
    const y = size - badgeH - 1;
    const r = badgeH / 2;

    ctx.beginPath();
    ctx.roundRect(x, y, badgeW, badgeH, r);
    ctx.fillStyle = "#ef4444";
    ctx.fill();
    ctx.lineWidth = 3;
    ctx.strokeStyle = "#ffffff";
    ctx.stroke();

    ctx.fillStyle = "#ffffff";
    ctx.font = `bold ${label.length >= 3 ? 16 : 19}px system-ui, sans-serif`;
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(label, x + badgeW / 2, y + badgeH / 2 + 1);

    return canvas.toDataURL("image/png");
  }

  function getTotalUnreadCount() {
    let total = 0;
    for (const c of state.unread.values()) total += c;
    return total;
  }

  function stopTabAlert() {
    if (tabAlert.blinkTimer) {
      clearInterval(tabAlert.blinkTimer);
      tabAlert.blinkTimer = null;
    }
    tabAlert.blinkOn = false;
    if (faviconLink && tabAlert.baseHref) faviconLink.href = tabAlert.baseHref;
    document.title = BASE_TITLE;
  }

  function syncTabNotification() {
    const total = getTotalUnreadCount();
    if (total <= 0) {
      stopTabAlert();
      return;
    }

    const badgeUrl = buildBadgedFaviconUrl(total);
    const renderFrame = () => {
      tabAlert.blinkOn = !tabAlert.blinkOn;
      if (faviconLink) {
        faviconLink.href = tabAlert.blinkOn ? badgeUrl : tabAlert.baseHref;
      }
      document.title = tabAlert.blinkOn
        ? `(${total}) Nouveau${total > 1 ? "x" : ""} message${total > 1 ? "s" : ""} — Nuke.Chat`
        : BASE_TITLE;
    };

    if (!tabAlert.blinkTimer) {
      tabAlert.blinkOn = false;
      renderFrame();
      tabAlert.blinkTimer = setInterval(renderFrame, 700);
    } else if (tabAlert.blinkOn && faviconLink) {
      faviconLink.href = badgeUrl;
    }
  }

  function showDesktopNotification(title, body, convId) {
    if (!document.hidden || typeof Notification === "undefined") return;
    if (Notification.permission !== "granted") return;
    try {
      const n = new Notification(title, {
        body,
        icon: tabAlert.baseHref || undefined,
        tag: convId || "nuke-chat",
        silent: true, // Le son est géré par playNotificationSound()
      });
      n.onclick = () => {
        window.focus();
        if (convId) selectConversation(convId);
        n.close();
      };
    } catch (_) {}
  }

  function handleTabBecameVisible() {
    if (!document.hidden && state.activeConv && state.unread.has(state.activeConv)) {
      state.unread.delete(state.activeConv);
      renderSidebar();
      syncTabNotification();
    }
  }

  document.addEventListener("visibilitychange", handleTabBecameVisible);
  window.addEventListener("focus", handleTabBecameVisible);

  // --- Gestion des thèmes (Actuel / Black / White) ---
  const THEMES = [
    { id: "default", label: "Thème : Actuel", cls: "" },
    { id: "black",   label: "Thème : Noir",   cls: "theme-black" },
    { id: "light",   label: "Thème : Blanc",  cls: "theme-light" },
  ];
  let currentThemeIdx = 0;

  function applyTheme(idx) {
    currentThemeIdx = idx % THEMES.length;
    document.body.classList.remove("theme-black", "theme-light");
    const t = THEMES[currentThemeIdx];
    if (t.cls) document.body.classList.add(t.cls);
    if (themeToggleBtn) themeToggleBtn.textContent = t.label;
    try { localStorage.setItem("nuke_chat_theme", t.id); } catch (_) {}
  }

  try {
    const saved = localStorage.getItem("nuke_chat_theme");
    const foundIdx = THEMES.findIndex((t) => t.id === saved);
    if (foundIdx >= 0) applyTheme(foundIdx);
  } catch (_) {}

  if (themeToggleBtn) {
    themeToggleBtn.addEventListener("click", () => {
      applyTheme(currentThemeIdx + 1);
    });
  }

  // --- Redimensionnement dynamique des panneaux (max 1/3 de la fenêtre) ---
  function initResizers() {
    const notifBar = $("notif-bar");
    const resizerH = $("resizer-h");
    const sidebar = $("sidebar");
    const resizerV = $("resizer-v");
    const usersSection = $("users-section");
    const resizerUsers = $("resizer-users");

    let dragMode = null; // "notif" | "sidebar" | "users"

    const stopDrag = () => {
      if (!dragMode) return;
      dragMode = null;
      resizerH?.classList.remove("dragging");
      resizerV?.classList.remove("dragging");
      resizerUsers?.classList.remove("dragging");
      document.body.style.userSelect = "";
      document.body.style.cursor = "";
    };

    resizerH?.addEventListener("mousedown", (e) => {
      e.preventDefault();
      dragMode = "notif";
      resizerH.classList.add("dragging");
      document.body.style.userSelect = "none";
      document.body.style.cursor = "row-resize";
    });

    resizerV?.addEventListener("mousedown", (e) => {
      e.preventDefault();
      dragMode = "sidebar";
      resizerV.classList.add("dragging");
      document.body.style.userSelect = "none";
      document.body.style.cursor = "col-resize";
    });

    resizerUsers?.addEventListener("mousedown", (e) => {
      e.preventDefault();
      dragMode = "users";
      resizerUsers.classList.add("dragging");
      document.body.style.userSelect = "none";
      document.body.style.cursor = "row-resize";
    });

    window.addEventListener("mousemove", (e) => {
      if (!dragMode) return;
      if (dragMode === "notif" && notifBar) {
        const maxH = Math.floor(window.innerHeight / 3);
        const newH = Math.max(64, Math.min(maxH, e.clientY));
        notifBar.style.height = `${newH}px`;
      } else if (dragMode === "sidebar" && sidebar) {
        const maxW = Math.floor(window.innerWidth / 3);
        const newW = Math.max(170, Math.min(maxW, e.clientX));
        sidebar.style.width = `${newW}px`;
      } else if (dragMode === "users" && sidebar && usersSection) {
        const rect = sidebar.getBoundingClientRect();
        const relY = e.clientY - rect.top;
        const maxUsersH = Math.max(80, rect.height - 80);
        const newUsersH = Math.max(60, Math.min(maxUsersH, relY));
        usersSection.style.flex = `0 0 ${newUsersH}px`;
      }
    });

    window.addEventListener("mouseup", stopDrag);
    window.addEventListener("blur", stopDrag);
    window.addEventListener("resize", () => {
      if (notifBar) {
        const maxH = Math.floor(window.innerHeight / 3);
        if (notifBar.offsetHeight > maxH) notifBar.style.height = `${maxH}px`;
      }
      if (sidebar) {
        const maxW = Math.floor(window.innerWidth / 3);
        if (sidebar.offsetWidth > maxW) sidebar.style.width = `${maxW}px`;
      }
    });
  }
  initResizers();

  // --- Helpers Base64 & Compression ---
  function bytesToB64(bytes) {
    let bin = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function compressBytes(u8) {
    if (typeof CompressionStream === "undefined") return { data: u8, compressed: false };
    const cs = new CompressionStream("deflate-raw");
    const writer = cs.writable.getWriter();
    writer.write(u8);
    writer.close();
    const buf = await new Response(cs.readable).arrayBuffer();
    const comp = new Uint8Array(buf);
    if (comp.length < u8.length) return { data: comp, compressed: true };
    return { data: u8, compressed: false };
  }

  async function decompressBytes(u8, compressed) {
    if (!compressed || typeof DecompressionStream === "undefined") return u8;
    const ds = new DecompressionStream("deflate-raw");
    const writer = ds.writable.getWriter();
    writer.write(u8);
    writer.close();
    const buf = await new Response(ds.readable).arrayBuffer();
    return new Uint8Array(buf);
  }

  // --- Cryptographie WebCrypto (ECDH P-256 + AES-GCM 256) ---
  async function initIdentity() {
    state.ecdhKeyPair = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" },
      true,
      ["deriveKey"]
    );
    state.publicJwk = await crypto.subtle.exportKey("jwk", state.ecdhKeyPair.publicKey);
  }

  async function computePublicFingerprint(jwk) {
    const raw = enc.encode(`${jwk.crv}:${jwk.x}:${jwk.y}`);
    const digest = await crypto.subtle.digest("SHA-256", raw);
    const hex = Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    return hex.match(/.{1,4}/g).join(" ").toUpperCase();
  }

  function pubkeyFingerprintKey(jwk) {
    if (!jwk) return "";
    return `${jwk.x || ""}:${jwk.y || ""}`;
  }

  async function deriveSharedAes(userEntry) {
    if (userEntry.sharedAesKey) return userEntry.sharedAesKey;
    const peerPub = await crypto.subtle.importKey(
      "jwk",
      userEntry.pubkey,
      { name: "ECDH", namedCurve: "P-256" },
      false,
      []
    );
    const aesKey = await crypto.subtle.deriveKey(
      { name: "ECDH", public: peerPub },
      state.ecdhKeyPair.privateKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
    userEntry.sharedAesKey = aesKey;
    return aesKey;
  }

  async function generateRoomKey() {
    return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  }

  async function encryptPayloadWithKey(aesKey, obj) {
    const plainBytes = enc.encode(JSON.stringify(obj));
    const { data, compressed } = await compressBytes(plainBytes);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, data);
    return {
      c: compressed ? 1 : 0,
      iv: bytesToB64(iv),
      ct: bytesToB64(new Uint8Array(ct)),
    };
  }

  async function decryptPayloadWithKey(aesKey, env) {
    const iv = b64ToBytes(env.iv);
    const ct = b64ToBytes(env.ct);
    const decBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, aesKey, ct);
    const plainBytes = await decompressBytes(new Uint8Array(decBuf), env.c === 1);
    return JSON.parse(dec.decode(plainBytes));
  }

  // --- Distribution des clés de salon ---
  async function ensureAndDistributeRoomKeys() {
    for (const [roomId, room] of state.rooms.entries()) {
      if (room.creator_id !== state.selfId) continue;

      let roomKey = state.roomKeys.get(roomId);
      if (!roomKey) {
        roomKey = await generateRoomKey();
        state.roomKeys.set(roomId, roomKey);
      }

      const rawRoomKey = await crypto.subtle.exportKey("raw", roomKey);
      for (const uid of room.members) {
        if (uid === state.selfId) continue;
        const userEntry = state.users.get(uid);
        if (!userEntry) continue;

        const keyHash = userEntry.pubkeyHash || pubkeyFingerprintKey(userEntry.pubkey);
        const tag = `${roomId}|${uid}|${keyHash}`;
        if (state.sentKeys.has(tag)) continue;

        try {
          const sharedKey = await deriveSharedAes(userEntry);
          const iv = crypto.getRandomValues(new Uint8Array(12));
          const wrapped = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, sharedKey, rawRoomKey);

          sendWs({
            type: "room_key",
            room_id: roomId,
            target_user: uid,
            iv: bytesToB64(iv),
            key_ct: bytesToB64(new Uint8Array(wrapped)),
          });
          state.sentKeys.add(tag);
        } catch (err) {
          console.error("Erreur chiffrement clé de salon:", err);
        }
      }
    }
  }

  async function handleIncomingRoomKey(msg) {
    const sender = state.users.get(msg.from);
    if (!sender) return;
    try {
      const sharedKey = await deriveSharedAes(sender);
      const iv = b64ToBytes(msg.iv);
      const wrapped = b64ToBytes(msg.key_ct);
      const rawKey = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, sharedKey, wrapped);
      const roomKey = await crypto.subtle.importKey(
        "raw",
        rawKey,
        { name: "AES-GCM", length: 256 },
        true,
        ["encrypt", "decrypt"]
      );
      state.roomKeys.set(msg.room_id, roomKey);
      if (state.activeConv === `room:${msg.room_id}`) {
        renderMessages();
      }
    } catch (err) {
      console.error("Échec déchiffrement clé de salon:", err);
    }
  }

  // --- WebRTC DataChannel (P2P direct) ---
  function initiateWebRtcIfNeeded(peerId) {
    if (peerId === state.selfId || state.peers.has(peerId)) return;
    if (state.selfId > peerId) return; // L'ID le plus petit initie l'offre

    const pc = new RTCPeerConnection({ iceServers: [] });
    const dc = pc.createDataChannel("nuke_p2p", { ordered: true });
    const peerObj = { pc, dc, ready: false };
    state.peers.set(peerId, peerObj);

    setupDataChannel(peerId, dc);
    pc.onicecandidate = (e) => {
      if (e.candidate) {
        sendWs({ type: "rtc_signal", target_user: peerId, signal: { candidate: e.candidate } });
      }
    };
    pc.onconnectionstatechange = () => {
      if (["failed", "closed", "disconnected"].includes(pc.connectionState)) {
        state.peers.delete(peerId);
        renderSidebar();
      }
    };

    pc.createOffer()
      .then((offer) => pc.setLocalDescription(offer))
      .then(() => {
        sendWs({ type: "rtc_signal", target_user: peerId, signal: { sdp: pc.localDescription } });
      })
      .catch(() => state.peers.delete(peerId));
  }

  function setupDataChannel(peerId, dc) {
    dc.onopen = () => {
      const p = state.peers.get(peerId);
      if (p) p.ready = true;
      renderSidebar();
    };
    dc.onclose = () => {
      state.peers.delete(peerId);
      renderSidebar();
    };
    dc.onmessage = async (ev) => {
      try {
        const pkt = JSON.parse(ev.data);
        pkt.from = peerId;
        await handleIncomingEncryptedPacket(pkt);
      } catch (_) {}
    };
  }

  async function handleRtcSignal(msg) {
    const peerId = msg.from;
    let peerObj = state.peers.get(peerId);
    if (!peerObj) {
      const pc = new RTCPeerConnection({ iceServers: [] });
      peerObj = { pc, dc: null, ready: false };
      state.peers.set(peerId, peerObj);
      pc.ondatachannel = (ev) => {
        peerObj.dc = ev.channel;
        setupDataChannel(peerId, ev.channel);
      };
      pc.onicecandidate = (e) => {
        if (e.candidate) {
          sendWs({ type: "rtc_signal", target_user: peerId, signal: { candidate: e.candidate } });
        }
      };
      pc.onconnectionstatechange = () => {
        if (["failed", "closed", "disconnected"].includes(pc.connectionState)) {
          state.peers.delete(peerId);
          renderSidebar();
        }
      };
    }

    const { pc } = peerObj;
    const sig = msg.signal;
    try {
      if (sig.sdp) {
        await pc.setRemoteDescription(new RTCSessionDescription(sig.sdp));
        if (sig.sdp.type === "offer") {
          const answer = await pc.createAnswer();
          await pc.setLocalDescription(answer);
          sendWs({ type: "rtc_signal", target_user: peerId, signal: { sdp: pc.localDescription } });
        }
      } else if (sig.candidate) {
        await pc.addIceCandidate(new RTCIceCandidate(sig.candidate));
      }
    } catch (_) {}
  }

  // --- Console de notifications en haut (SALON / USER / MESSAGE) ---
  function pushNotification(roomLabel, userLabel, previewText, convId, isSystem = false) {
    const empty = notifConsole.querySelector(".notif-empty");
    if (empty) empty.remove();

    const line = document.createElement("div");
    line.className = "notif-line";

    const rSpan = document.createElement("span");
    rSpan.className = "n-room";
    rSpan.textContent = roomLabel;

    const sep1 = document.createTextNode(" / ");

    const uSpan = document.createElement("span");
    uSpan.className = "n-user";
    uSpan.textContent = userLabel;

    const sep2 = document.createTextNode(" / ");

    const mSpan = document.createElement("span");
    mSpan.className = "n-msg";
    mSpan.textContent = previewText;
    if (isSystem) {
      mSpan.style.color = "#f87171";
    }

    line.append(rSpan, sep1, uSpan, sep2, mSpan);
    if (convId) {
      line.addEventListener("click", () => selectConversation(convId));
    }

    notifConsole.prepend(line);
    while (notifConsole.children.length > MAX_NOTIF_LINES) {
      notifConsole.removeChild(notifConsole.lastChild);
    }
  }

  // --- Réception & Envoi des messages chiffrés ---
  async function handleIncomingEncryptedPacket(pkt) {
    const sender = state.users.get(pkt.from);
    if (!sender) return;

    let convId = null;
    let roomLabel = "";
    let payload = null;

    if (pkt.target_user) {
      if (pkt.target_user !== state.selfId) return;
      convId = `dm:${pkt.from}`;
      roomLabel = "Privé";
      const aesKey = await deriveSharedAes(sender);
      payload = await decryptPayloadWithKey(aesKey, pkt.env);
    } else if (pkt.room_id) {
      convId = `room:${pkt.room_id}`;
      const room = state.rooms.get(pkt.room_id);
      roomLabel = room ? room.name : pkt.room_id;
      const roomKey = state.roomKeys.get(pkt.room_id);
      if (!roomKey) return;
      payload = await decryptPayloadWithKey(roomKey, pkt.env);
    } else {
      return;
    }

    const msgRecord = {
      fromId: pkt.from,
      fromName: sender.name,
      ts: payload.ts || Date.now(),
      text: payload.text || "",
      media: payload.media || null,
      mine: false,
    };

    appendMessageToConv(convId, msgRecord);

    const preview = msgRecord.text
      ? msgRecord.text.replace(/\s+/g, " ").slice(0, 80)
      : (msgRecord.media ? `[Fichier: ${msgRecord.media.name}]` : "");

    pushNotification(roomLabel, sender.name, preview, convId);
    playNotificationSound();
    showDesktopNotification(`${roomLabel} — ${sender.name}`, preview, convId);

    const isFocusedActiveConv = !document.hidden && state.activeConv === convId;
    if (!isFocusedActiveConv) {
      state.unread.set(convId, (state.unread.get(convId) || 0) + 1);
      renderSidebar();
      syncTabNotification();
    }
    if (state.activeConv === convId) {
      renderMessages();
    }
  }

  function appendMessageToConv(convId, record) {
    if (!state.conversations.has(convId)) state.conversations.set(convId, []);
    state.conversations.get(convId).push(record);
  }

  async function sendPayload(payload) {
    const convId = state.activeConv;

    if (convId.startsWith("dm:")) {
      const targetId = convId.slice(3);
      const targetUser = state.users.get(targetId);
      if (!targetUser) {
        pushNotification("Privé", "Système", "Destinataire introuvable ou déconnecté.", null, true);
        return false;
      }

      const aesKey = await deriveSharedAes(targetUser);
      const env = await encryptPayloadWithKey(aesKey, payload);
      const pkt = { type: "chat_msg", target_user: targetId, env };

      const peer = state.peers.get(targetId);
      if (peer && peer.ready && peer.dc && peer.dc.readyState === "open") {
        peer.dc.send(JSON.stringify(pkt));
      } else {
        sendWs(pkt);
      }
      return true;
    } else if (convId.startsWith("room:")) {
      const roomId = convId.slice(5);
      const room = state.rooms.get(roomId);
      const roomLabel = room ? room.name : roomId;
      let roomKey = state.roomKeys.get(roomId);

      if (!roomKey && room && room.creator_id === state.selfId) {
        await ensureAndDistributeRoomKeys();
        roomKey = state.roomKeys.get(roomId);
      }

      if (!roomKey) {
        pushNotification(
          roomLabel,
          "Système",
          "Envoi impossible : clé de chiffrement du salon en attente.",
          convId,
          true
        );
        return false;
      }

      const env = await encryptPayloadWithKey(roomKey, payload);
      sendWs({ type: "chat_msg", room_id: roomId, env });
      return true;
    }

    return false;
  }

  // --- WebSocket ---
  function sendWs(obj) {
    if (state.ws && state.ws.readyState === WebSocket.OPEN) {
      state.ws.send(JSON.stringify(obj));
    }
  }

  function connectWebSocket(username) {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${location.host}/tchatservice/ws`);
    state.ws = ws;

    ws.onopen = () => {
      sendWs({
        type: "join",
        username,
        pubkey: state.publicJwk,
      });
    };

    ws.onmessage = async (ev) => {
      let msg;
      try { msg = JSON.parse(ev.data); } catch (_) { return; }

      if (msg.type === "state") {
        state.selfId = msg.self_id;

        const nextUsers = new Map();
        for (const u of msg.users) {
          const prev = state.users.get(u.id);
          const nextHash = pubkeyFingerprintKey(u.pubkey);
          const keyChanged = !prev || prev.pubkeyHash !== nextHash;
          nextUsers.set(u.id, {
            id: u.id,
            name: u.name,
            pubkey: u.pubkey,
            pubkeyHash: nextHash,
            sharedAesKey: keyChanged ? null : prev.sharedAesKey,
          });
          if (u.id === state.selfId) {
            state.selfName = u.name;
            meBadge.textContent = u.name;
          }
        }
        state.users = nextUsers;

        for (const [peerId, peerObj] of state.peers.entries()) {
          if (!state.users.has(peerId)) {
            try { peerObj.pc.close(); } catch (_) {}
            state.peers.delete(peerId);
          }
        }

        const nextRooms = new Map();
        for (const r of msg.rooms) nextRooms.set(r.id, r);
        state.rooms = nextRooms;

        if (state.activeConv.startsWith("room:")) {
          const rid = state.activeConv.slice(5);
          if (!state.rooms.has(rid)) state.activeConv = "room:general";
        } else if (state.activeConv.startsWith("dm:")) {
          const uid = state.activeConv.slice(3);
          if (!state.users.has(uid)) state.activeConv = "room:general";
        }

        await ensureAndDistributeRoomKeys();
        for (const uid of state.users.keys()) initiateWebRtcIfNeeded(uid);

        renderSidebar();
        updateHeader();
      } else if (msg.type === "room_key") {
        await handleIncomingRoomKey(msg);
      } else if (msg.type === "chat_msg") {
        await handleIncomingEncryptedPacket(msg);
      } else if (msg.type === "rtc_signal") {
        await handleRtcSignal(msg);
      } else if (msg.type === "typing") {
        handleTypingEvent(msg);
      }
    };

    ws.onclose = () => {
      pushNotification("Système", "Serveur", "Connexion interrompue.", null, true);
    };
  }

  // --- Indicateur d'écriture ---
  function handleTypingEvent(msg) {
    const convId = msg.target_user ? `dm:${msg.from}` : `room:${msg.room_id}`;
    if (!state.typingUsers.has(convId)) state.typingUsers.set(convId, new Map());
    const map = state.typingUsers.get(convId);

    if (map.has(msg.from)) clearTimeout(map.get(msg.from));
    if (msg.is_typing) {
      const tid = setTimeout(() => {
        map.delete(msg.from);
        if (state.activeConv === convId) renderTyping();
      }, 3500);
      map.set(msg.from, tid);
    } else {
      map.delete(msg.from);
    }
    if (state.activeConv === convId) renderTyping();
  }

  function renderTyping() {
    const map = state.typingUsers.get(state.activeConv);
    if (!map || map.size === 0) {
      typingIndicator.textContent = "";
      return;
    }
    const names = Array.from(map.keys())
      .map((id) => state.users.get(id)?.name)
      .filter(Boolean);
    typingIndicator.textContent = names.length
      ? `${names.join(", ")} ${names.length > 1 ? "sont" : "est"} en train d'écrire...`
      : "";
  }

  function notifyTyping(isTyping) {
    if (state.isTypingSent === isTyping) return;
    state.isTypingSent = isTyping;
    if (state.activeConv.startsWith("dm:")) {
      sendWs({ type: "typing", target_user: state.activeConv.slice(3), is_typing: isTyping });
    } else if (state.activeConv.startsWith("room:")) {
      sendWs({ type: "typing", room_id: state.activeConv.slice(5), is_typing: isTyping });
    }
  }

  // --- Affichage du code de sécurité (personnel ou d'un utilisateur) ---
  async function showFingerprintModal(jwk, userName = null) {
    if (!jwk) return;
    if (userName) {
      if (fpModalTitle) fpModalTitle.textContent = `Code de sécurité de ${userName} (SHA-256)`;
      if (fpModalHint) fpModalHint.textContent = `Vérifiez que ce code correspond à celui affiché chez ${userName} pour garantir l'absence d'interception :`;
    } else {
      if (fpModalTitle) fpModalTitle.textContent = "Votre empreinte publique (SHA-256)";
      if (fpModalHint) fpModalHint.textContent = "Comparez ce code avec votre interlocuteur pour garantir l'absence d'interception :";
    }
    fpValue.textContent = await computePublicFingerprint(jwk);
    fpModal.classList.remove("hidden");
  }

  // --- Rendu UI ---
  function selectConversation(convId) {
    state.activeConv = convId;
    state.unread.delete(convId);
    renderSidebar();
    syncTabNotification();
    updateHeader();
    renderMessages();
    renderTyping();
  }

  async function updateHeader() {
    inviteBtn.classList.add("hidden");
    leaveRoomBtn.classList.add("hidden");
    if (peerFpBadge) {
      peerFpBadge.classList.add("hidden");
      peerFpBadge.textContent = "";
      peerFpBadge.onclick = null;
    }

    if (state.activeConv.startsWith("room:")) {
      const rid = state.activeConv.slice(5);
      const room = state.rooms.get(rid);
      activeTitle.textContent = room ? `# ${room.name}` : "# Salon";
      activeSubtitle.textContent = room
        ? `${room.members.length} membre(s) • Chiffrement AES-GCM 256`
        : "";
      if (room && !room.is_general) {
        leaveRoomBtn.classList.remove("hidden");
        if (room.creator_id === state.selfId && room.members.length < 10) {
          inviteBtn.classList.remove("hidden");
        }
      }
    } else if (state.activeConv.startsWith("dm:")) {
      const uid = state.activeConv.slice(3);
      const u = state.users.get(uid);
      const peer = state.peers.get(uid);
      activeTitle.textContent = u ? `@ ${u.name}` : "@ Privé";
      activeSubtitle.textContent = peer && peer.ready
        ? "Canal direct WebRTC P2P + E2EE"
        : "Relais chiffré E2EE";

      if (u && u.pubkey && peerFpBadge) {
        const fp = await computePublicFingerprint(u.pubkey);
        if (state.activeConv === `dm:${uid}`) {
          peerFpBadge.textContent = `🔑 ${fp}`;
          peerFpBadge.onclick = () => showFingerprintModal(u.pubkey, u.name);
          peerFpBadge.classList.remove("hidden");
        }
      }
    }
  }

  function renderSidebar() {
    // Utilisateurs connectés (hors soi-même)
    usersList.innerHTML = "";
    const others = Array.from(state.users.values()).filter((u) => u.id !== state.selfId);
    usersCount.textContent = String(others.length);

    for (const u of others) {
      const convId = `dm:${u.id}`;
      const li = document.createElement("li");
      li.className = "item-row" + (state.activeConv === convId ? " active" : "");

      const nameSpan = document.createElement("span");
      nameSpan.className = "item-name user-name-link";
      nameSpan.textContent = u.name;
      nameSpan.title = `Cliquer pour voir le code de sécurité de ${u.name}`;
      nameSpan.addEventListener("click", (e) => {
        e.stopPropagation();
        selectConversation(convId);
        showFingerprintModal(u.pubkey, u.name);
      });
      li.appendChild(nameSpan);

      const rightBox = document.createElement("span");
      rightBox.style.display = "flex";
      rightBox.style.gap = "6px";
      rightBox.style.alignItems = "center";

      const peer = state.peers.get(u.id);
      if (peer && peer.ready) {
        const rtc = document.createElement("span");
        rtc.className = "rtc-tag";
        rtc.textContent = "P2P";
        rightBox.appendChild(rtc);
      }

      const unread = state.unread.get(convId) || 0;
      if (unread > 0) {
        const pill = document.createElement("span");
        pill.className = "unread-dot";
        pill.textContent = String(unread);
        rightBox.appendChild(pill);
      }

      li.appendChild(rightBox);
      li.addEventListener("click", () => selectConversation(convId));
      usersList.appendChild(li);
    }

    // Salons
    roomsList.innerHTML = "";
    for (const r of state.rooms.values()) {
      const convId = `room:${r.id}`;
      const li = document.createElement("li");
      li.className = "item-row" + (state.activeConv === convId ? " active" : "");

      const nameSpan = document.createElement("span");
      nameSpan.className = "item-name";
      nameSpan.textContent = `# ${r.name}`;
      li.appendChild(nameSpan);

      const unread = state.unread.get(convId) || 0;
      if (unread > 0) {
        const pill = document.createElement("span");
        pill.className = "unread-dot";
        pill.textContent = String(unread);
        li.appendChild(pill);
      }

      li.addEventListener("click", () => selectConversation(convId));
      roomsList.appendChild(li);
    }
  }

  function renderMessages() {
    messagesBox.innerHTML = "";
    const list = state.conversations.get(state.activeConv) || [];

    for (const m of list) {
      const bubble = document.createElement("div");
      bubble.className = "msg-bubble" + (m.mine ? " mine" : "");

      const meta = document.createElement("div");
      meta.className = "msg-meta";

      const sender = document.createElement("span");
      sender.className = "msg-sender";
      sender.textContent = m.mine ? "Moi" : m.fromName;

      const time = document.createElement("span");
      time.textContent = new Date(m.ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

      meta.append(sender, time);
      bubble.appendChild(meta);

      if (m.text) {
        const p = document.createElement("div");
        p.className = "msg-text";
        p.textContent = m.text;
        bubble.appendChild(p);
      }

      if (m.media) {
        const mediaWrap = document.createElement("div");
        mediaWrap.className = "msg-media";

        const rawBytes = b64ToBytes(m.media.dataB64);
        const SAFE_INLINE_TYPES = /^(image\/(png|jpe?g|gif|webp|bmp|avif)|video\/(mp4|webm|ogg)|audio\/(mpeg|mp3|ogg|wav|webm|aac|flac))$/i;
        const isSafeInline = SAFE_INLINE_TYPES.test(m.media.mime || "");
        const blob = new Blob([rawBytes], { type: isSafeInline ? m.media.mime : "application/octet-stream" });
        const url = URL.createObjectURL(blob);

        if (isSafeInline && m.media.mime.startsWith("image/")) {
          const img = document.createElement("img");
          img.src = url;
          img.alt = m.media.name;
          mediaWrap.appendChild(img);
        } else if (isSafeInline && m.media.mime.startsWith("video/")) {
          const vid = document.createElement("video");
          vid.src = url;
          vid.controls = true;
          mediaWrap.appendChild(vid);
        } else if (isSafeInline && m.media.mime.startsWith("audio/")) {
          const aud = document.createElement("audio");
          aud.src = url;
          aud.controls = true;
          mediaWrap.appendChild(aud);
        }

        const dl = document.createElement("a");
        dl.href = url;
        dl.download = m.media.name;
        dl.className = "download-link";
        dl.textContent = `⬇ Télécharger ${m.media.name} (${(m.media.size / 1024).toFixed(1)} Ko)`;
        mediaWrap.appendChild(dl);

        bubble.appendChild(mediaWrap);
      }

      messagesBox.appendChild(bubble);
    }

    messagesBox.scrollTop = messagesBox.scrollHeight;
  }

  // --- Gestion des fichiers (max 35 Mo) ---
  fileInput.addEventListener("change", () => {
    const file = fileInput.files[0];
    if (!file) return;
    if (file.size > MAX_FILE_BYTES) {
      alert("Ce fichier dépasse la limite maximale autorisée de 35 Mo.");
      fileInput.value = "";
      return;
    }
    state.pendingFile = file;
    attachmentName.textContent = `📎 ${file.name} (${(file.size / (1024 * 1024)).toFixed(2)} Mo)`;
    attachmentPreview.classList.remove("hidden");
  });

  removeAttachmentBtn.addEventListener("click", () => {
    state.pendingFile = null;
    fileInput.value = "";
    attachmentPreview.classList.add("hidden");
  });

  // --- Envoi formulaire message ---
  chatForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    unlockAudio();
    const text = msgInput.value.trim();
    const file = state.pendingFile;
    if (!text && !file) return;

    let mediaObj = null;
    if (file) {
      const buf = await file.arrayBuffer();
      mediaObj = {
        name: file.name,
        mime: file.type || "application/octet-stream",
        size: file.size,
        dataB64: bytesToB64(new Uint8Array(buf)),
      };
    }

    const payload = { ts: Date.now(), text, media: mediaObj };
    const sent = await sendPayload(payload);
    if (!sent) return;

    appendMessageToConv(state.activeConv, {
      fromId: state.selfId,
      fromName: state.selfName,
      ts: payload.ts,
      text: payload.text,
      media: payload.media,
      mine: true,
    });
    renderMessages();

    msgInput.value = "";
    state.pendingFile = null;
    fileInput.value = "";
    attachmentPreview.classList.add("hidden");
    notifyTyping(false);
  });

  msgInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      chatForm.requestSubmit();
    }
  });

  msgInput.addEventListener("input", () => {
    notifyTyping(true);
    clearTimeout(state.typingTimer);
    state.typingTimer = setTimeout(() => notifyTyping(false), 1800);
  });

  // --- Modale Salon (création & invitation) ---
  function openRoomModal(mode) {
    state.modalMode = mode;
    modalChecklist.innerHTML = "";

    let existingMembers = new Set([state.selfId]);
    if (mode === "create") {
      modalTitle.textContent = "Nouveau salon privé";
      modalRoomName.value = "";
      modalRoomName.classList.remove("hidden");
    } else {
      const rid = state.activeConv.slice(5);
      const room = state.rooms.get(rid);
      if (!room) return;
      modalTitle.textContent = `Inviter dans #${room.name}`;
      modalRoomName.classList.add("hidden");
      existingMembers = new Set(room.members);
    }

    for (const u of state.users.values()) {
      if (existingMembers.has(u.id)) continue;
      const label = document.createElement("label");
      label.className = "check-row";
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.value = u.id;
      label.append(cb, document.createTextNode(u.name));
      modalChecklist.appendChild(label);
    }

    roomModal.classList.remove("hidden");
  }

  newRoomBtn.addEventListener("click", () => openRoomModal("create"));
  inviteBtn.addEventListener("click", () => openRoomModal("invite"));
  modalCancelBtn.addEventListener("click", () => roomModal.classList.add("hidden"));

  modalConfirmBtn.addEventListener("click", () => {
    const selected = Array.from(modalChecklist.querySelectorAll("input:checked")).map((el) => el.value);
    if (state.modalMode === "create") {
      const name = modalRoomName.value.trim();
      if (!name) return;
      sendWs({ type: "create_room", name, members: selected });
    } else {
      const rid = state.activeConv.slice(5);
      if (selected.length > 0) {
        sendWs({ type: "invite_members", room_id: rid, members: selected });
      }
    }
    roomModal.classList.add("hidden");
  });

  leaveRoomBtn.addEventListener("click", () => {
    if (!state.activeConv.startsWith("room:")) return;
    const rid = state.activeConv.slice(5);
    if (rid === "general") return;
    sendWs({ type: "leave_room", room_id: rid });
    state.roomKeys.delete(rid);
    selectConversation("room:general");
  });

  // --- Empreinte & Destruction complète (Quitter) ---
  fingerprintBtn.addEventListener("click", async () => {
    await showFingerprintModal(state.publicJwk, null);
  });
  fpCloseBtn.addEventListener("click", () => fpModal.classList.add("hidden"));

  // --- Modale À propos (au clic sur le logo) ---
  if (appLogo) {
    appLogo.addEventListener("click", () => aboutModal?.classList.remove("hidden"));
  }
  if (aboutCloseBtn) {
    aboutCloseBtn.addEventListener("click", () => aboutModal?.classList.add("hidden"));
  }

  quitBtn.addEventListener("click", () => {
    try { if (state.ws) state.ws.close(); } catch (_) {}
    for (const p of state.peers.values()) {
      try { p.pc.close(); } catch (_) {}
    }
    state.peers.clear();
    state.conversations.clear();
    state.unread.clear();
    stopTabAlert();
    state.roomKeys.clear();
    state.sentKeys.clear();
    state.users.clear();
    state.rooms.clear();
    state.ecdhKeyPair = null;
    state.publicJwk = null;
    messagesBox.innerHTML = "";
    notifConsole.innerHTML = '<div class="notif-empty">Aucune notification récente.</div>';
    appShell.classList.add("hidden");
    loginScreen.classList.remove("hidden");
  });

  // --- Connexion initiale ---
  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const username = usernameInput.value.trim();
    if (!username) return;
    unlockAudio();
    if (typeof Notification !== "undefined" && Notification.permission === "default") {
      Notification.requestPermission().catch(() => {});
    }
    await initIdentity();
    loginScreen.classList.add("hidden");
    appShell.classList.remove("hidden");
    connectWebSocket(username);
  });
})();
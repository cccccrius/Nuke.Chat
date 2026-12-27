(() => {
  "use strict";

  // --- État en mémoire navigateur uniquement (aucune base de données disque) ---
  const state = {
    ws: null,
    selfId: null,
    username: "",
    ecdhKeyPair: null,
    selfPubJwk: null,
    users: new Map(),       // id -> { id, name, pubkey, cryptoKey }
    rooms: new Map(),       // id -> { id, name, creator_id, is_general, members }
    roomKeys: new Map(),    // roomId -> CryptoKey (AES-GCM 256)
    activeTarget: { kind: "room", id: "general" }, // { kind: "room"|"dm", id }
    conversations: new Map(), // key ("room:general" | "dm:u_2") -> Array<msgObj>
    unread: new Set(),
    peers: new Map()        // userId -> { pc, dc } WebRTC DataChannel pour échange direct P2P
  };

  // --- Utilitaires Base64 & Compression légère (Deflate-raw natif navigateur) ---
  function bufToB64(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  function b64ToBuf(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  }

  async function compressBytes(uint8) {
    if (typeof CompressionStream === "undefined") return { compressed: false, data: uint8 };
    const cs = new CompressionStream("deflate-raw");
    const writer = cs.writable.getWriter();
    writer.write(uint8);
    writer.close();
    const buf = await new Response(cs.readable).arrayBuffer();
    return { compressed: true, data: new Uint8Array(buf) };
  }

  async function decompressBytes(uint8, isCompressed) {
    if (!isCompressed) return uint8;
    const ds = new DecompressionStream("deflate-raw");
    const writer = ds.writable.getWriter();
    writer.write(uint8).catch(() => {});
    writer.close().catch(() => {});
    const reader = ds.readable.getReader();
    const parts = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > 50 * 1024 * 1024) { await reader.cancel(); throw new Error("message trop volumineux"); }
      parts.push(value);
    }
    return new Uint8Array(await new Blob(parts).arrayBuffer());
  }

  // --- Cryptographie WebCrypto (ECDH P-256 + AES-GCM 256 accéléré matériellement) ---
  async function initIdentityCrypto() {
    state.ecdhKeyPair = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" },
      true,
      ["deriveKey"]
    );
    state.selfPubJwk = await crypto.subtle.exportKey("jwk", state.ecdhKeyPair.publicKey);

    state.selfCode = await fingerprint(state.selfPubJwk);
  }

  // Code de sécurité : à comparer de vive voix pour détecter une clé substituée
  async function fingerprint(jwk) {
    const h = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(jwk.x + "." + jwk.y));
    return Array.from(new Uint8Array(h).slice(0, 8), (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase().match(/.{4}/g).join(" ");
  }

  async function getSharedKeyWithUser(userId) {
    const u = state.users.get(userId);
    if (!u || !u.pubkey) return null;
    if (u.sharedAesKey) return u.sharedAesKey;
    const peerPub = await crypto.subtle.importKey(
      "jwk",
      u.pubkey,
      { name: "ECDH", namedCurve: "P-256" },
      false,
      []
    );
    u.sharedAesKey = await crypto.subtle.deriveKey(
      { name: "ECDH", public: peerPub },
      state.ecdhKeyPair.privateKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
    return u.sharedAesKey;
  }

  async function ensureRoomKey(roomId) {
    if (state.roomKeys.has(roomId)) return state.roomKeys.get(roomId);
    const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
    state.roomKeys.set(roomId, key);
    return key;
  }

  const sentKeys = new Set();
  async function distributeRoomKey(roomId, memberIds) {
    const rKey = await ensureRoomKey(roomId);
    const rawKey = await crypto.subtle.exportKey("raw", rKey);
    for (const uid of memberIds) {
      if (uid === state.selfId) continue;
      const shared = await getSharedKeyWithUser(uid);
      if (!shared || sentKeys.has(roomId + "|" + uid)) continue;
      sentKeys.add(roomId + "|" + uid);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const enc = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, shared, rawKey);
      wsSend({
        type: "room_key",
        room_id: roomId,
        from: state.selfId,
        target_user: uid,
        iv: bufToB64(iv),
        key_ct: bufToB64(enc)
      });
    }
  }

  async function encryptEnvelope(aesKey, plainObj) {
    const raw = new TextEncoder().encode(JSON.stringify(plainObj));
    const { compressed, data } = await compressBytes(raw);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, data);
    return {
      c: compressed ? 1 : 0,
      iv: bufToB64(iv),
      ct: bufToB64(ct)
    };
  }

  async function decryptEnvelope(aesKey, env) {
    const iv = new Uint8Array(b64ToBuf(env.iv));
    const ct = b64ToBuf(env.ct);
    const decBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, aesKey, ct);
    const raw = await decompressBytes(new Uint8Array(decBuf), env.c === 1);
    return JSON.parse(new TextDecoder().decode(raw));
  }

  // --- Échanges directs P2P (WebRTC DataChannel sur LAN) avec repli WebSocket ---
  function setupPeerConnection(peerId, isInitiator) {
    if (state.peers.has(peerId)) return state.peers.get(peerId);
    const pc = new RTCPeerConnection({ iceServers: [] }); // LAN pur, zéro serveur STUN externe
    const entry = { pc, dc: null };
    state.peers.set(peerId, entry);

    const bindChannel = (dc) => {
      entry.dc = dc;
      dc.onmessage = async (ev) => {
        try {
          const pkt = JSON.parse(ev.data);
          pkt.from = peerId;
          pkt.target_user = state.selfId;
          delete pkt.room_id;
          await handleIncomingEncryptedPacket(pkt);
        } catch (_) {}
      };
    };

    if (isInitiator) {
      const dc = pc.createDataChannel("tchat_direct", { ordered: true });
      bindChannel(dc);
    } else {
      pc.ondatachannel = (ev) => bindChannel(ev.channel);
    }

    pc.onicecandidate = (ev) => {
      if (ev.candidate) {
        wsSend({
          type: "rtc_signal",
          from: state.selfId,
          target_user: peerId,
          signal: { candidate: ev.candidate }
        });
      }
    };

    if (isInitiator) {
      pc.createOffer().then(async (offer) => {
        await pc.setLocalDescription(offer);
        wsSend({
          type: "rtc_signal",
          from: state.selfId,
          target_user: peerId,
          signal: { sdp: pc.localDescription }
        });
      }).catch(() => {});
    }
    return entry;
  }

  async function handleRtcSignal(msg) {
    const peerId = msg.from;
    const sig = msg.signal;
    if (!peerId || !sig) return;
    const entry = setupPeerConnection(peerId, false);
    if (sig.sdp) {
      await entry.pc.setRemoteDescription(new RTCSessionDescription(sig.sdp));
      if (sig.sdp.type === "offer") {
        const answer = await entry.pc.createAnswer();
        await entry.pc.setLocalDescription(answer);
        wsSend({
          type: "rtc_signal",
          from: state.selfId,
          target_user: peerId,
          signal: { sdp: entry.pc.localDescription }
        });
      }
    } else if (sig.candidate) {
      try {
        await entry.pc.addIceCandidate(new RTCIceCandidate(sig.candidate));
      } catch (_) {}
    }
  }

  function wsSend(obj) {
    if (state.ws && state.ws.readyState === WebSocket.OPEN) {
      state.ws.send(JSON.stringify(obj));
    }
  }

  // --- Réception & Déchiffrement des messages ---
  async function handleIncomingEncryptedPacket(pkt) {
    const fromId = pkt.from;
    const sender = state.users.get(fromId);
    if (!sender) return;
    const senderName = sender.name;

    let aesKey = null;
    let convKey = "";
    let salonLabel = "";

    if (pkt.room_id) {
      convKey = "room:" + pkt.room_id;
      const r = state.rooms.get(pkt.room_id);
      salonLabel = r ? r.name : pkt.room_id;
      aesKey = state.roomKeys.get(pkt.room_id);
    } else if (pkt.target_user) {
      convKey = "dm:" + fromId;
      salonLabel = "Direct (" + senderName + ")";
      aesKey = await getSharedKeyWithUser(fromId);
    }

    if (!aesKey) return;
    let payload;
    try {
      payload = await decryptEnvelope(aesKey, pkt.env);
    } catch (_) {
      return;
    }

    const record = {
      fromId,
      senderName,
      mine: false,
      time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
      text: payload.text || "",
      file: payload.file || null
    };

    if (!state.conversations.has(convKey)) state.conversations.set(convKey, []);
    state.conversations.get(convKey).push(record);

    // Notification cliquable en haut : SALON / USER / MESSAGE
    const preview = record.text ? record.text : (record.file ? "[Fichier] " + record.file.name : "");
    addTopNotification(
      salonLabel,
      senderName,
      preview,
      pkt.room_id ? { kind: "room", id: pkt.room_id } : { kind: "dm", id: fromId }
    );

    const activeKey = state.activeTarget.kind + ":" + state.activeTarget.id;
    if (activeKey === convKey) {
      renderMessages();
    } else {
      state.unread.add(convKey);
      renderSidebar();
    }
  }

  function addTopNotification(salon, user, message, target) {
    const consoleEl = document.getElementById("notif-console");
    const line = document.createElement("div");
    line.className = "notif-line";
    line.textContent = `${salon} / ${user} / ${message}`;
    line.addEventListener("click", () => {
      if (target.kind === "room" && !state.rooms.has(target.id)) return;
      if (target.kind === "dm" && !state.users.has(target.id)) return;
      selectTarget(target.kind, target.id);
    });
    consoleEl.appendChild(line);
    consoleEl.scrollTop = consoleEl.scrollHeight;
  }

  // --- Rendu UI ---
  function selectTarget(kind, id) {
    state.activeTarget = { kind, id };
    state.unread.delete(kind + ":" + id);
    if (kind === "dm") {
      setupPeerConnection(id, true);
    }
    renderSidebar();
    renderChatHeader();
    renderMessages();
  }

  function renderSidebar() {
    const usersList = document.getElementById("users-list");
    const roomsList = document.getElementById("rooms-list");
    const usersCount = document.getElementById("users-count");

    usersList.innerHTML = "";
    let count = 0;
    for (const [uid, u] of state.users.entries()) {
      if (uid === state.selfId) continue;
      count++;
      const li = document.createElement("li");
      const key = "dm:" + uid;
      if (state.activeTarget.kind === "dm" && state.activeTarget.id === uid) {
        li.classList.add("active");
      }
      const span = document.createElement("span");
      span.textContent = u.name;
      li.appendChild(span);
      if (state.unread.has(key)) {
        const dot = document.createElement("span");
        dot.className = "unread-dot";
        li.appendChild(dot);
      }
      li.addEventListener("click", () => selectTarget("dm", uid));
      usersList.appendChild(li);
    }
    usersCount.textContent = String(count);

    roomsList.innerHTML = "";
    for (const [rid, r] of state.rooms.entries()) {
      const li = document.createElement("li");
      const key = "room:" + rid;
      if (state.activeTarget.kind === "room" && state.activeTarget.id === rid) {
        li.classList.add("active");
      }
      const span = document.createElement("span");
      span.textContent = r.is_general ? `# ${r.name}` : `# ${r.name} (${r.members.length}/10)`;
      li.appendChild(span);
      if (state.unread.has(key)) {
        const dot = document.createElement("span");
        dot.className = "unread-dot";
        li.appendChild(dot);
      }
      li.addEventListener("click", () => selectTarget("room", rid));
      roomsList.appendChild(li);
    }
  }

  function renderChatHeader() {
    const titleEl = document.getElementById("active-title");
    const metaEl = document.getElementById("active-meta");
    const inviteBtn = document.getElementById("invite-room-btn");
    const leaveBtn = document.getElementById("leave-room-btn");

    inviteBtn.classList.add("hidden");
    leaveBtn.classList.add("hidden");

    if (state.activeTarget.kind === "room") {
      const r = state.rooms.get(state.activeTarget.id);
      if (!r) return;
      titleEl.textContent = `# ${r.name}`;
      if (r.is_general) {
        metaEl.textContent = "Salon général — ouvert à tous, chiffré & compressé";
      } else {
        const memberNames = r.members
          .map((id) => (id === state.selfId ? state.username : (state.users.get(id)?.name || "...")))
          .join(", ");
        metaEl.textContent = `Membres (${r.members.length}/10) : ${memberNames}`;
        leaveBtn.classList.remove("hidden");
        if (r.creator_id === state.selfId && r.members.length < 10) {
          inviteBtn.classList.remove("hidden");
        }
      }
    } else {
      const u = state.users.get(state.activeTarget.id);
      titleEl.textContent = u ? `Tchat direct : ${u.name}` : "Utilisateur déconnecté";
      metaEl.textContent = u && u.code ? `Chiffré — code de sécurité de ${u.name} : ${u.code}` : "Échange direct chiffré";
      leaveBtn.classList.remove("hidden");
    }
  }

  function renderMessages() {
    const box = document.getElementById("messages-box");
    const key = state.activeTarget.kind + ":" + state.activeTarget.id;
    const list = state.conversations.get(key) || [];
    box.innerHTML = "";

    for (const m of list) {
      const div = document.createElement("div");
      div.className = "msg-bubble" + (m.mine ? " mine" : "");

      const meta = document.createElement("div");
      meta.className = "msg-meta";
      meta.textContent = `${m.senderName} • ${m.time}`;
      div.appendChild(meta);

      if (m.text) {
        const txt = document.createElement("div");
        txt.textContent = m.text;
        div.appendChild(txt);
      }

      if (m.file) {
        const mediaDiv = document.createElement("div");
        mediaDiv.className = "msg-media";
        // aperçu réservé à des formats inertes ; le reste n'est que téléchargeable
        const mime = String(m.file.mime);
        const safe = /^(image\/(png|jpeg|gif|webp)|video\/(mp4|webm|ogg)|audio\/(mpeg|mp4|ogg|wav|webm|flac))$/.test(mime);
        const name = String(m.file.name).replace(/[\u0000-\u001f\u200e\u200f\u202a-\u202e\u2066-\u2069\/\\]/g, "_").slice(0, 120);
        if (!m.blobUrl) m.blobUrl = URL.createObjectURL(new Blob([b64ToBuf(m.file.b64)], { type: safe ? mime : "application/octet-stream" }));
        const blobUrl = m.blobUrl;

        if (safe) {
          const el = document.createElement(mime.startsWith("image/") ? "img" : mime.startsWith("video/") ? "video" : "audio");
          el.src = blobUrl;
          if (el.tagName === "IMG") el.alt = name; else el.controls = true;
          mediaDiv.appendChild(el);
        }

        const dl = document.createElement("a");
        dl.href = blobUrl;
        dl.download = name;
        dl.className = "download-link";
        dl.textContent = `⬇ Télécharger ${name}`;
        mediaDiv.appendChild(dl);

        div.appendChild(mediaDiv);
      }

      box.appendChild(div);
    }
    box.scrollTop = box.scrollHeight;
  }

  // --- Envoi de message ou média ---
  async function sendPayload(plainObj) {
    if (state.activeTarget.kind === "room") {
      const rid = state.activeTarget.id;
      const rKey = state.roomKeys.get(rid);
      if (!rKey) return;
      const env = await encryptEnvelope(rKey, plainObj);
      wsSend({
        type: "chat_msg",
        room_id: rid,
        from: state.selfId,
        sender_name: state.username,
        env
      });
    } else {
      const uid = state.activeTarget.id;
      const shared = await getSharedKeyWithUser(uid);
      if (!shared) return;
      const env = await encryptEnvelope(shared, plainObj);
      const pkt = {
        type: "chat_msg",
        target_user: uid,
        from: state.selfId,
        sender_name: state.username,
        env
      };
      // Privilégie l'échange direct WebRTC DataChannel si ouvert, sinon relais WebSocket
      const peer = state.peers.get(uid);
      if (peer && peer.dc && peer.dc.readyState === "open") {
        peer.dc.send(JSON.stringify(pkt));
      } else {
        wsSend(pkt);
      }
    }

    const convKey = state.activeTarget.kind + ":" + state.activeTarget.id;
    if (!state.conversations.has(convKey)) state.conversations.set(convKey, []);
    state.conversations.get(convKey).push({
      fromId: state.selfId,
      senderName: state.username,
      mine: true,
      time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
      text: plainObj.text || "",
      file: plainObj.file || null
    });
    renderMessages();
  }

  // --- Connexion WebSocket ---
  function connectWebSocket() {
    const proto = location.protocol === "https:" ? "wss://" : "ws://";
    const ws = new WebSocket(proto + location.host + "/tchatservice/ws");
    state.ws = ws;

    ws.onopen = () => {
      wsSend({
        type: "join",
        username: state.username,
        pubkey: state.selfPubJwk
      });
    };

    let queue = Promise.resolve();
    const handle = async (ev) => {
      const msg = JSON.parse(ev.data);

      if (msg.type === "state") {
        state.selfId = msg.self_id;
        state.username = msg.users.find((u) => u.id === msg.self_id)?.name || state.username;
        document.getElementById("self-badge").textContent = `Connecté : ${state.username} · mon code : ${state.selfCode}`;

        const nextUsers = new Map();
        for (const u of msg.users) {
          const prev = state.users.get(u.id);
          nextUsers.set(u.id, {
            id: u.id,
            name: u.name,
            pubkey: u.pubkey,
            code: prev ? prev.code : await fingerprint(u.pubkey),
            sharedAesKey: prev ? prev.sharedAesKey : null
          });
        }
        state.users = nextUsers;

        const nextRooms = new Map();
        for (const r of msg.rooms) {
          nextRooms.set(r.id, r);
        }
        state.rooms = nextRooms;
        // le responsable d'un salon (le plus ancien pour le général) partage sa clé aux membres
        for (const r of nextRooms.values()) {
          if (r.creator_id === state.selfId) await distributeRoomKey(r.id, r.members);
        }

        if (state.activeTarget.kind === "room" && !state.rooms.has(state.activeTarget.id)) {
          state.activeTarget = { kind: "room", id: "general" };
        }
        if (state.activeTarget.kind === "dm" && !state.users.has(state.activeTarget.id)) {
          state.activeTarget = { kind: "room", id: "general" };
        }

        renderSidebar();
        renderChatHeader();
      } else if (msg.type === "room_key") {
        if (state.rooms.get(msg.room_id)?.creator_id !== msg.from) return;
        const shared = await getSharedKeyWithUser(msg.from);
        if (!shared) return;
        const iv = new Uint8Array(b64ToBuf(msg.iv));
        const rawKey = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, shared, b64ToBuf(msg.key_ct));
        const aesKey = await crypto.subtle.importKey("raw", rawKey, { name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
        state.roomKeys.set(msg.room_id, aesKey);
      } else if (msg.type === "chat_msg") {
        await handleIncomingEncryptedPacket(msg);
      } else if (msg.type === "rtc_signal") {
        await handleRtcSignal(msg);
      }
    };

    ws.onmessage = (ev) => { queue = queue.then(() => handle(ev)).catch((e) => console.error(e)); };

    ws.onclose = () => {
      addTopNotification("Système", "Serveur", "Connexion interrompue", { kind: "room", id: "general" });
    };
  }

  // --- Redimensionnement de la colonne latérale et de la console haute (jamais cachées, max 1/3 de l'écran) ---
  function initResizers() {
    const sidebar = document.getElementById("sidebar");
    const resizer = document.getElementById("resizer");
    const notifBar = document.getElementById("notif-bar");
    const notifResizer = document.getElementById("notif-resizer");
    let draggingSidebar = false;
    let draggingConsole = false;

    resizer.addEventListener("mousedown", (e) => {
      e.preventDefault();
      draggingSidebar = true;
    });

    notifResizer.addEventListener("mousedown", (e) => {
      e.preventDefault();
      draggingConsole = true;
    });

    window.addEventListener("mousemove", (e) => {
      if (draggingSidebar) {
        const maxW = Math.floor(window.innerWidth / 3);
        const minW = 170;
        const clampedW = Math.max(minW, Math.min(maxW, e.clientX));
        sidebar.style.width = clampedW + "px";
      }
      if (draggingConsole) {
        const maxH = Math.floor(window.innerHeight / 3);
        const minH = 64;
        const clampedH = Math.max(minH, Math.min(maxH, e.clientY));
        notifBar.style.height = clampedH + "px";
      }
    });

    window.addEventListener("mouseup", () => {
      draggingSidebar = false;
      draggingConsole = false;
    });

    window.addEventListener("resize", () => {
      const maxW = Math.floor(window.innerWidth / 3);
      if (sidebar.offsetWidth > maxW) {
        sidebar.style.width = Math.max(170, maxW) + "px";
      }
      const maxH = Math.floor(window.innerHeight / 3);
      if (notifBar.offsetHeight > maxH) {
        notifBar.style.height = Math.max(64, maxH) + "px";
      }
    });
  }

  // --- Sélecteur de thème : Actuel -> Sombre (noir pur) -> Clair ---
  function initThemeSwitcher() {
    const btn = document.getElementById("theme-toggle-btn");
    const themes = [
      { cls: "", label: "Thème : Actuel" },
      { cls: "theme-black", label: "Thème : Sombre" },
      { cls: "theme-light", label: "Thème : Clair" }
    ];
    let idx = 0;

    const applyTheme = () => {
      document.body.classList.remove("theme-black", "theme-light");
      if (themes[idx].cls) {
        document.body.classList.add(themes[idx].cls);
      }
      btn.textContent = themes[idx].label;
    };

    applyTheme();
    btn.addEventListener("click", () => {
      idx = (idx + 1) % themes.length;
      applyTheme();
    });
  }

  // --- Événements UI ---
  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const val = document.getElementById("username-input").value.trim();
    if (!val) return;
    state.username = val;
    await initIdentityCrypto();
    document.getElementById("login-screen").classList.add("hidden");
    document.getElementById("app-shell").classList.remove("hidden");
    initResizers();
    initThemeSwitcher();
    connectWebSocket();
  });

  document.getElementById("chat-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = document.getElementById("msg-input");
    const text = input.value.trim();
    if (!text) return;
    input.value = "";
    await sendPayload({ text });
  });

  document.getElementById("file-input").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    e.target.value = "";
    if (!file) return;
    if (file.size > 35 * 1024 * 1024) {
      alert("Fichier trop volumineux (limite 35 Mo).");
      return;
    }
    const buf = await file.arrayBuffer();
    await sendPayload({
      text: "",
      file: {
        name: file.name,
        mime: file.type || "application/octet-stream",
        b64: bufToB64(buf)
      }
    });
  });

  // Création d'un salon (limite 10 utilisateurs)
  document.getElementById("open-create-room-btn").addEventListener("click", () => {
    const list = document.getElementById("create-users-checklist");
    list.innerHTML = "";
    for (const [uid, u] of state.users.entries()) {
      if (uid === state.selfId) continue;
      const lbl = document.createElement("label");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.value = uid;
      cb.addEventListener("change", () => {
        const checked = list.querySelectorAll("input:checked");
        if (checked.length > 9) cb.checked = false; // 9 invités + créateur = 10 max
      });
      lbl.appendChild(cb);
      lbl.appendChild(document.createTextNode(u.name));
      list.appendChild(lbl);
    }
    document.getElementById("new-room-name").value = "";
    document.getElementById("create-room-modal").classList.remove("hidden");
  });

  document.getElementById("cancel-create-btn").addEventListener("click", () => {
    document.getElementById("create-room-modal").classList.add("hidden");
  });

  document.getElementById("confirm-create-btn").addEventListener("click", () => {
    const name = document.getElementById("new-room-name").value.trim();
    if (!name) return;
    const members = Array.from(document.querySelectorAll("#create-users-checklist input:checked")).map((c) => c.value);
    wsSend({ type: "create_room", name, members });
    document.getElementById("create-room-modal").classList.add("hidden");
  });

  // Ajout d'utilisateurs dans un salon existant par son créateur
  document.getElementById("invite-room-btn").addEventListener("click", () => {
    if (state.activeTarget.kind !== "room") return;
    const r = state.rooms.get(state.activeTarget.id);
    if (!r || r.creator_id !== state.selfId) return;

    const remaining = Math.max(0, 10 - r.members.length);
    document.getElementById("invite-limit-hint").textContent =
      `Places restantes dans ce salon : ${remaining} (limite totale : 10 utilisateurs)`;

    const list = document.getElementById("invite-users-checklist");
    list.innerHTML = "";
    for (const [uid, u] of state.users.entries()) {
      if (r.members.includes(uid)) continue;
      const lbl = document.createElement("label");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.value = uid;
      cb.addEventListener("change", () => {
        const checked = list.querySelectorAll("input:checked");
        if (checked.length > remaining) cb.checked = false;
      });
      lbl.appendChild(cb);
      lbl.appendChild(document.createTextNode(u.name));
      list.appendChild(lbl);
    }
    document.getElementById("invite-modal").classList.remove("hidden");
  });

  document.getElementById("cancel-invite-btn").addEventListener("click", () => {
    document.getElementById("invite-modal").classList.add("hidden");
  });

  document.getElementById("confirm-invite-btn").addEventListener("click", () => {
    if (state.activeTarget.kind !== "room") return;
    const members = Array.from(document.querySelectorAll("#invite-users-checklist input:checked")).map((c) => c.value);
    if (members.length > 0) {
      wsSend({ type: "invite_members", room_id: state.activeTarget.id, members });
    }
    document.getElementById("invite-modal").classList.add("hidden");
  });

  // Quitter un salon ou une discussion directe
  document.getElementById("leave-room-btn").addEventListener("click", () => {
    if (state.activeTarget.kind === "room") {
      const rid = state.activeTarget.id;
      if (rid === "general") return;
      wsSend({ type: "leave_room", room_id: rid });
      state.conversations.delete("room:" + rid);
      state.roomKeys.delete(rid);
    } else if (state.activeTarget.kind === "dm") {
      const uid = state.activeTarget.id;
      state.conversations.delete("dm:" + uid);
      const peer = state.peers.get(uid);
      if (peer) {
        try { peer.pc.close(); } catch (_) {}
        state.peers.delete(uid);
      }
    }
    selectTarget("room", "general");
  });

  // --- Popup intégrée À propos (clic sur le logo Nuke.Chat) ---
  const brandLogoBtn = document.getElementById("brand-logo-btn");
  const aboutModal = document.getElementById("about-modal");
  const closeAboutBtn = document.getElementById("close-about-btn");

  if (brandLogoBtn && aboutModal && closeAboutBtn) {
    brandLogoBtn.addEventListener("click", () => {
      aboutModal.classList.remove("hidden");
    });
    closeAboutBtn.addEventListener("click", () => {
      aboutModal.classList.add("hidden");
    });
    aboutModal.addEventListener("click", (e) => {
      if (e.target === aboutModal) {
        aboutModal.classList.add("hidden");
      }
    });
  }

})();

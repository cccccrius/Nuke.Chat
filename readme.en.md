# 🚀 Nuke.Chat

**Nuke.Chat** is a lightweight, secure, and fully portable LAN messaging server paired with a modern web interface. Designed to run without administrator privileges or an external database, it automatically unpacks its web assets and TLS certificates into a local `nuke.chat/` folder.

---

## ✨ Key Features

### 🖥️ Portable Native Server (C++17 — Qt6 & GTK4)
* **Dual Native GUIs**: Builds both a **Qt6** binary (`nuke_chat_qt`) and a **GTK4** binary (`nuke_chat_gtk`) bundled with the official application icon.
* **100% Self-Contained & Portable**: Web assets (`index.html`, `style.css`, `app.js`) are embedded directly inside the executable. On startup, the server automatically creates the `nuke.chat/` directory and generates self-signed TLS certificates if missing, without ever overwriting your existing customized files.
* **No Root / Admin Required**: Listens by default on unprivileged ports **8443** (HTTPS/WSS on both LAN IP and `127.0.0.1`) and **8080** (automatic HTTP-to-HTTPS redirect).
* **One-Click Desktop Integration**: Built-in *Shortcut* button that silently creates or updates the `.desktop` launcher and application icons in your user profile (`~/.local/share/`).
* **Minimal Logging**: Real-time server console logging only connection and disconnection events formatted as `USER / IP connecté YYYYMMDD_HHMMSS` and `USER / IP déconnecté YYYYMMDD_HHMMSS`.

### 💬 Web Chat Platform (`nuke.chat/`)
* **End-to-End Encryption (E2EE) & Compression**:
  * *Direct Chats*: **ECDH P-256** key exchange, **AES-GCM 256-bit** encryption via the native WebCrypto API, and peer-to-peer **WebRTC DataChannel** over the local network (with automatic secure WebSocket fallback).
  * *Rooms*: Per-room AES-GCM 256-bit encryption combined with **Deflate** compression (`CompressionStream` / `DecompressionStream`) to save bandwidth with minimal CPU overhead.
* **Rooms & Direct Messaging**:
  * Frictionless login by entering a display name.
  * Default `# salon général` room available to all users immediately upon joining.
  * Private room creation (up to **10 users** max), ability for the room creator to invite additional connected users later, and option to leave any room or direct chat at any time.
* **File & Media Sharing**: Upload and download files, images, videos, and audio clips with built-in inline previews.
* **Resizable Layout & Three Themes**:
  * Clickable top notification console (`ROOM / USER / MESSAGE`) vertically resizable up to one-third of the screen height.
  * Horizontally resizable sidebar (connected users on top, rooms on the bottom, up to one-third of the screen width).
  * Top-right theme switcher cycling between **Actual** (deep slate blue), **Dark** (pure `#000000` black), and **Light**.
  * Built-in *About* popup triggered by clicking the centered top logo (`Nuke.Chat v1.0 par Cyb9617`).

---

## 🛠️ Prerequisites & Building (Debian / Ubuntu)

The `build.sh` script automatically checks for and installs missing build dependencies (`build-essential`, `cmake`, `pkg-config`, `libssl-dev`, `libjson-glib-dev`, `libgtk-4-dev`, `qt6-base-dev`) before compiling both binaries:

```bash
chmod +x build.sh
./build.sh
```

Once built, both standalone binaries are placed in the root directory:
* `./nuke_chat_qt` (Qt6 interface)
* `./nuke_chat_gtk` (GTK4 interface)

---

## 🚀 Usage

1. **Deploy Anywhere**: Copy `nuke_chat_qt` (or `nuke_chat_gtk`) into any folder (USB drive, home directory, or local LAN host).
2. **Start the Server**: Run the binary and click **Lancer** (Start):
   * The `nuke.chat/` directory is automatically created with the web app files and self-signed TLS certificate (`cert.pem` / `key.pem`).
   * Optional: click **Shortcut** to register the launcher in your desktop environment's application menu.
3. **Join the Chat**: Open a browser at `https://<SERVER_IP>:8443/nuke.chat/` (or `https://127.0.0.1:8443/nuke.chat/` locally), accept the self-signed certificate prompt, enter your username, and click **Entrer**.

### Custom Ports
You can override the default HTTPS and HTTP ports via command-line arguments:
```bash
./nuke_chat_qt [https_port] [http_port]
# Example:
./nuke_chat_qt 9443 9080
```

---

## 🔒 Privacy & Architecture

* **Zero Database**: No messages or shared files are stored on the server's disk. Active rooms and connected users exist strictly in volatile memory (RAM) and are cleared when the server stops.
* **Blind Relay**: The server only routes payloads that are already compressed and encrypted on the client side.

---

## 👤 Author

**Nuke.Chat v1.0** by **Cyb9617**
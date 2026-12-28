#include <gtk/gtk.h>
#include <json-glib/json-glib.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include "openssl_dyn.hpp"
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstring>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

// --- Limites (protection contre le déni de service) ---
static const int    MAX_CONN = 100, MAX_CONN_PER_IP = 10, MAX_ROOMS = 100;
static const size_t MAX_FRAME = 50u << 20;       // fichier de 35 Mo après encodage
static const size_t MAX_BEFORE_JOIN = 4096;
static const size_t MAX_QUEUE = 120u << 20;      // file d'envoi par client
static const size_t MAX_BUFFERED = 512u << 20;   // tampons de tous les clients
static const size_t MAX_BYTES_10S = 150u << 20;
static const int    MAX_MSGS_10S = 300;

using Clock = std::chrono::steady_clock;
static std::atomic<size_t> g_buffered{0};

struct Payload {  // message partagé entre destinataires, compté une seule fois
    std::string data;
    explicit Payload(std::string d) : data(std::move(d)) { g_buffered += data.size(); }
    ~Payload() { g_buffered -= data.size(); }
};

struct ClientSession {
    std::string id, username, pubkey;  // pubkey : JSON reconstruit par le serveur
    uint64_t num = 0;
    bool authenticated = false;
    int wake = -1;
    std::mutex q_mtx;
    std::deque<std::shared_ptr<Payload>> queue;
    size_t queued = 0;
    std::atomic<bool> dead{false};
    ~ClientSession() { if (wake >= 0) close(wake); }
};
using Client = std::shared_ptr<ClientSession>;

struct RoomInfo {
    std::string id, name, creator_id;
    bool is_general = false;
    std::vector<std::string> members;
};

struct ServerApp {
    std::string base_dir, web_root, cert_file, key_file;
    std::string lan_ip = "127.0.0.1";
    int http_port = 8080, https_port = 8443;
    std::atomic<bool> running{false};
    int http_fd = -1, https_fd_lan = -1, https_fd_lo = -1;
    SSL_CTX *ssl_ctx = nullptr;
    std::thread http_thread, https_lan_thread, https_lo_thread;
    std::mutex state_mtx;
    std::map<std::string, Client> clients;
    std::map<std::string, RoomInfo> rooms;
    uint64_t next_id = 1;
    std::mutex conn_mtx;
    std::set<int> conn_fds;
    std::map<std::string, int> per_ip;
    std::atomic<int> active{0};
};
static ServerApp g_app;

static std::string json_escape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

static std::string current_timestamp_compact() {
    std::time_t now = std::time(nullptr);
    std::tm tm_now{};
    localtime_r(&now, &tm_now);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y%m%d_%H%M%S", &tm_now);
    return std::string(buf);
}

static std::string get_executable_dir() {
    char buf[4096] = {0};
    ssize_t len = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (len > 0) {
        std::string p(buf, static_cast<size_t>(len));
        size_t slash = p.find_last_of('/');
        if (slash != std::string::npos) return p.substr(0, slash);
    }
    return ".";
}

static std::string detect_lan_ip() {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) return "127.0.0.1";
    sockaddr_in remote{};
    remote.sin_family = AF_INET;
    remote.sin_port = htons(53);
    inet_pton(AF_INET, "10.255.255.255", &remote.sin_addr);
    connect(sock, reinterpret_cast<sockaddr *>(&remote), sizeof(remote));
    sockaddr_in local{};
    socklen_t len = sizeof(local);
    std::string ip = "127.0.0.1";
    if (getsockname(sock, reinterpret_cast<sockaddr *>(&local), &len) == 0) {
        char buf[INET_ADDRSTRLEN] = {0};
        if (inet_ntop(AF_INET, &local.sin_addr, buf, sizeof(buf))) {
            ip = buf;
        }
    }
    close(sock);
    return ip;
}

struct LogMsg {
    std::string text;
};

static GtkWidget *g_gtk_window = nullptr;
static GtkWidget *g_gtk_toggle_btn = nullptr;
static GtkWidget *g_gtk_status_label = nullptr;
static GtkWidget *g_gtk_url_label = nullptr;
static GtkTextView *g_gtk_console_view = nullptr;

static gboolean idle_append_console(gpointer user_data) {
    auto *msg = static_cast<LogMsg *>(user_data);
    if (g_gtk_console_view) {
        GtkTextBuffer *buf = gtk_text_view_get_buffer(g_gtk_console_view);
        GtkTextIter end;
        gtk_text_buffer_get_end_iter(buf, &end);
        std::string line = msg->text + "\n";
        gtk_text_buffer_insert(buf, &end, line.c_str(), -1);
        gtk_text_buffer_get_end_iter(buf, &end);
        gtk_text_view_scroll_to_iter(g_gtk_console_view, &end, 0.0, FALSE, 0.0, 1.0);
    }
    delete msg;
    return G_SOURCE_REMOVE;
}

static void log_console(const std::string &text) {
    g_idle_add(idle_append_console, new LogMsg{text});
}

// --- Écrase le dossier nuke.chat et extrait la dernière version embarquée ---
static void ensure_portable_web_files() {
    std::error_code ec;
    std::filesystem::remove_all(g_app.web_root, ec);
    g_mkdir_with_parents(g_app.web_root.c_str(), 0755);
    struct Asset { const char *res; const char *name; };
    const Asset assets[] = {
        {"/fr/local/nuke_chat_gtk/index.html", "index.html"},
        {"/fr/local/nuke_chat_gtk/style.css",  "style.css"},
        {"/fr/local/nuke_chat_gtk/app.js",     "app.js"}
    };
    for (const auto &a : assets) {
        const std::string dst = g_app.web_root + "/" + a.name;
        GBytes *bytes = g_resources_lookup_data(a.res, G_RESOURCE_LOOKUP_FLAGS_NONE, nullptr);
        if (!bytes) continue;
        gsize len = 0;
        const void *data = g_bytes_get_data(bytes, &len);
        g_file_set_contents(dst.c_str(), static_cast<const char *>(data), static_cast<gssize>(len), nullptr);
        g_bytes_unref(bytes);
    }
}

static bool ensure_self_signed_cert() {
    ensure_portable_web_files();
    for (const char *f : {"/cert.pem", "/key.pem"}) unlink((g_app.web_root + f).c_str());
    const std::string dir = g_app.base_dir + "/certs";
    g_mkdir_with_parents(dir.c_str(), 0700);
    chmod(dir.c_str(), 0700);
    if (access(g_app.cert_file.c_str(), R_OK) == 0 && access(g_app.key_file.c_str(), R_OK) == 0) return true;
    std::string san = "subjectAltName=DNS:localhost,IP:127.0.0.1";
    if (g_app.lan_ip != "127.0.0.1") san += ",IP:" + g_app.lan_ip;
    const char *argv[] = {"openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", g_app.key_file.c_str(),
                          "-out", g_app.cert_file.c_str(), "-days", "365", "-subj", "/CN=localhost", "-addext", san.c_str(), nullptr};
    gint statut = 1;
    gchar *out = nullptr, *err = nullptr;
    const bool ok = g_spawn_sync(nullptr, const_cast<gchar **>(argv), nullptr, G_SPAWN_SEARCH_PATH, nullptr, nullptr,
                                 &out, &err, &statut, nullptr) && statut == 0;
    g_free(out);
    g_free(err);
    if (!ok) { log_console("[ERREUR TLS] Échec de génération du certificat via openssl."); return false; }
    chmod(g_app.key_file.c_str(), 0600);
    log_console("[TLS] Nouveau certificat généré dans certs/");
    return true;
}

// --- E/S TLS non bloquantes : un seul thread touche à chaque connexion ---
struct Conn {
    int fd;
    SSL *ssl;
    bool wait(int err, Clock::time_point fin) {
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) return false;
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(fin - Clock::now()).count();
        pollfd p{fd, short(err == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT), 0};
        return ms > 0 && poll(&p, 1, int(ms)) > 0 && g_app.running.load();
    }
    bool write(const void *data, size_t len, int secondes = 30) {
        const auto fin = Clock::now() + std::chrono::seconds(secondes);
        for (size_t done = 0; done < len;) {
            ERR_clear_error();
            int n = SSL_write(ssl, static_cast<const char *>(data) + done, int(std::min(len - done, size_t(65536))));
            if (n > 0) done += n;
            else if (!wait(SSL_get_error(ssl, n), fin)) return false;
        }
        return true;
    }
    bool frame(uint8_t opcode, const std::string &body) {
        std::string h(1, char(0x80 | opcode));
        const uint64_t len = body.size();
        if (len <= 125) h += char(len);
        else {
            const int octets = len <= 65535 ? 2 : 8;
            h += char(octets == 2 ? 126 : 127);
            for (int i = octets - 1; i >= 0; --i) h += char((len >> (i * 8)) & 0xFF);
        }
        return write(h.data(), h.size()) && write(body.data(), body.size(), 120);
    }
};

static void enqueue(const Client &c, const std::shared_ptr<Payload> &p) {
    {
        std::lock_guard<std::mutex> lk(c->q_mtx);
        if (c->queued + p->data.size() > MAX_QUEUE) c->dead = true;
        else { c->queue.push_back(p); c->queued += p->data.size(); }
    }
    uint64_t un = 1;
    if (write(c->wake, &un, sizeof(un)) < 0) c->dead = true;
}

// --- État ---
static std::string json_quote(const std::string &s) { return "\"" + json_escape(s) + "\""; }

static std::string build_state_json_locked(const std::string &for_id) {
    Client doyen;
    std::string users, rooms, tous;
    for (const auto &kv : g_app.clients) {
        const auto &c = kv.second;
        if (!c->authenticated) continue;
        if (!doyen || c->num < doyen->num) doyen = c;
        users += (users.empty() ? "{" : ",{") + std::string("\"id\":") + json_quote(c->id) + ",\"name\":" + json_quote(c->username)
               + ",\"pubkey\":" + c->pubkey + "}";
        tous += (tous.empty() ? "" : ",") + json_quote(c->id);
    }
    for (const auto &kv : g_app.rooms) {
        const auto &r = kv.second;
        if (!r.is_general && std::find(r.members.begin(), r.members.end(), for_id) == r.members.end()) continue;
        std::string membres = r.is_general ? tous : "";
        if (!r.is_general)
            for (const auto &m : r.members) membres += (membres.empty() ? "" : ",") + json_quote(m);
        rooms += (rooms.empty() ? "{" : ",{") + std::string("\"id\":") + json_quote(r.id) + ",\"name\":" + json_quote(r.name)
               + ",\"creator_id\":" + json_quote(r.is_general && doyen ? doyen->id : r.creator_id)
               + ",\"is_general\":" + (r.is_general ? "true" : "false") + ",\"members\":[" + membres + "]}";
    }
    return "{\"type\":\"state\",\"self_id\":" + json_quote(for_id) + ",\"users\":[" + users + "],\"rooms\":[" + rooms + "]}";
}

static void broadcast_state_all() {
    std::lock_guard<std::mutex> lk(g_app.state_mtx);
    for (const auto &kv : g_app.clients)
        if (kv.second->authenticated) enqueue(kv.second, std::make_shared<Payload>(build_state_json_locked(kv.first)));
}

// --- Lecture JSON stricte (json-glib) ---
static std::string str(JsonObject *o, const char *k) {
    JsonNode *n = o ? json_object_get_member(o, k) : nullptr;
    if (!n || !JSON_NODE_HOLDS_VALUE(n) || json_node_get_value_type(n) != G_TYPE_STRING) return "";
    return json_node_get_string(n);
}
static JsonObject *obj(JsonObject *o, const char *k) {
    JsonNode *n = json_object_get_member(o, k);
    return n && JSON_NODE_HOLDS_OBJECT(n) ? json_node_get_object(n) : nullptr;
}
static std::vector<std::string> arr(JsonObject *o, const char *k) {
    std::vector<std::string> r;
    JsonNode *n = json_object_get_member(o, k);
    if (!n || !JSON_NODE_HOLDS_ARRAY(n)) return r;
    JsonArray *a = json_node_get_array(n);
    for (guint i = 0; i < json_array_get_length(a) && r.size() < 100; i++) {
        JsonNode *e = json_array_get_element(a, i);
        if (JSON_NODE_HOLDS_VALUE(e) && json_node_get_value_type(e) == G_TYPE_STRING) r.push_back(json_node_get_string(e));
    }
    return r;
}

static std::string clean_name(const std::string &s, int max) {
    std::string r;
    int n = 0;
    for (const char *p = s.c_str(); *p && n < max; p = g_utf8_next_char(p)) {
        gunichar c = g_utf8_get_char(p);
        if (g_unichar_iscntrl(c) || g_unichar_type(c) == G_UNICODE_FORMAT) continue;
        r.append(p, g_utf8_next_char(p) - p);
        n++;
    }
    while (!r.empty() && r.back() == ' ') r.pop_back();
    while (!r.empty() && r.front() == ' ') r.erase(0, 1);
    return r;
}

static std::string fold(const std::string &s) {
    gchar *f = g_utf8_casefold(s.c_str(), -1);
    std::string r = f;
    g_free(f);
    return r;
}

static bool b64url43(const std::string &s) {
    return s.size() == 43 && std::all_of(s.begin(), s.end(), [](unsigned char c) { return isalnum(c) || c == '-' || c == '_'; });
}

static bool member(const RoomInfo &r, const std::string &id) {
    return r.is_general || std::find(r.members.begin(), r.members.end(), id) != r.members.end();
}

static bool handle_ws_message(const Client &client, const std::string &msg) {
    std::unique_ptr<JsonParser, void (*)(gpointer)> parser(json_parser_new(), g_object_unref);
    if (!json_parser_load_from_data(parser.get(), msg.c_str(), gssize(msg.size()), nullptr)) return false;
    JsonNode *root = json_parser_get_root(parser.get());
    if (!root || !JSON_NODE_HOLDS_OBJECT(root)) return false;
    JsonObject *o = json_node_get_object(root);
    const std::string type = str(o, "type");

    if (type == "join") {
        if (client->authenticated) return true;
        JsonObject *k = obj(o, "pubkey");
        const std::string x = str(k, "x"), y = str(k, "y");
        if (str(k, "kty") != "EC" || str(k, "crv") != "P-256" || !b64url43(x) || !b64url43(y)) return false;
        std::string base = clean_name(str(o, "username"), 32);
        if (base.empty()) base = "Anonyme";
        std::string name = base;
        {
            std::lock_guard<std::mutex> lk(g_app.state_mtx);
            auto pris = [&](const std::string &n) {
                for (const auto &kv : g_app.clients)
                    if (kv.second->authenticated && fold(kv.second->username) == fold(n)) return true;
                return false;
            };
            for (int i = 2; pris(name); i++) name = base + " (" + std::to_string(i) + ")";
            client->username = name;
            client->pubkey = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":" + json_quote(x) + ",\"y\":" + json_quote(y) + "}";
            client->authenticated = true;
        }
        log_console(name + " connecté " + current_timestamp_compact());
        broadcast_state_all();
        return true;
    }
    if (!client->authenticated) return false;

    if (type == "create_room" || type == "invite_members" || type == "leave_room") {
        const std::string room_id = str(o, "room_id");
        {
            std::lock_guard<std::mutex> lk(g_app.state_mtx);
            auto inviter = [&](RoomInfo &r) {
                for (const auto &uid : arr(o, "members")) {
                    if (r.members.size() >= 10) break;
                    auto it = g_app.clients.find(uid);
                    if (it != g_app.clients.end() && it->second->authenticated && !member(r, uid)) r.members.push_back(uid);
                }
            };
            if (type == "create_room") {
                const std::string name = clean_name(str(o, "name"), 48);
                if (name.empty() || g_app.rooms.size() >= size_t(MAX_ROOMS)) return true;
                RoomInfo r;
                r.id = "room_" + std::to_string(g_app.next_id++);
                r.name = name;
                r.creator_id = client->id;
                r.members.push_back(client->id);
                inviter(r);
                g_app.rooms[r.id] = r;
            } else {
                auto it = g_app.rooms.find(room_id);
                if (it == g_app.rooms.end() || it->second.is_general || !member(it->second, client->id)) return true;
                RoomInfo &r = it->second;
                if (type == "invite_members") {
                    if (r.creator_id != client->id) return true;
                    inviter(r);
                } else {
                    r.members.erase(std::remove(r.members.begin(), r.members.end(), client->id), r.members.end());
                    if (r.members.empty()) g_app.rooms.erase(it);
                    else if (r.creator_id == client->id) r.creator_id = r.members.front();
                }
            }
        }
        broadcast_state_all();
        return true;
    }

    if (type != "room_key" && type != "chat_msg" && type != "rtc_signal" && type != "typing") return true;

    const std::string target = str(o, "target_user"), room_id = str(o, "room_id");
    std::string body;
    if (type == "chat_msg") {
        JsonObject *e = obj(o, "env");
        const std::string iv = str(e, "iv"), ct = str(e, "ct");
        if (iv.empty() || ct.empty()) return true;
        JsonNode *cn = json_object_get_member(e, "c");
        const bool c = cn && JSON_NODE_HOLDS_VALUE(cn) && json_node_get_int(cn) == 1;
        body = std::string(",\"env\":{\"c\":") + (c ? "1" : "0") + ",\"iv\":" + json_quote(iv) + ",\"ct\":" + json_quote(ct) + "}";
    } else if (type == "room_key") {
        if (target.empty() || room_id.empty()) return true;
        body = ",\"iv\":" + json_quote(str(o, "iv")) + ",\"key_ct\":" + json_quote(str(o, "key_ct"));
    } else if (type == "typing") {
        JsonNode *tn = json_object_get_member(o, "is_typing");
        const bool is_typing = tn && JSON_NODE_HOLDS_VALUE(tn) && json_node_get_boolean(tn);
        body = std::string(",\"is_typing\":") + (is_typing ? "true" : "false");
    } else {
        JsonNode *sig = json_object_get_member(o, "signal");
        if (target.empty() || !sig || !JSON_NODE_HOLDS_OBJECT(sig) || msg.size() > 65536) return true;
        gchar *s = json_to_string(sig, FALSE);
        body = std::string(",\"signal\":") + s;
        g_free(s);
    }
    std::string out = "{\"type\":" + json_quote(type) + ",\"from\":" + json_quote(client->id);
    if (!room_id.empty()) out += ",\"room_id\":" + json_quote(room_id);
    if (!target.empty()) out += ",\"target_user\":" + json_quote(target);
    auto payload = std::make_shared<Payload>(out + body + "}");

    std::lock_guard<std::mutex> lk(g_app.state_mtx);
    const RoomInfo *room = nullptr;
    if (!room_id.empty()) {
        auto it = g_app.rooms.find(room_id);
        if (it == g_app.rooms.end() || !member(it->second, client->id)) return true;
        room = &it->second;
    }
    if (type == "room_key") {
        std::string tenant = room->creator_id;
        if (room->is_general) {
            uint64_t min = UINT64_MAX;
            for (const auto &kv : g_app.clients)
                if (kv.second->authenticated && kv.second->num < min) { min = kv.second->num; tenant = kv.first; }
        }
        if (tenant != client->id) return true;
    }
    for (const auto &kv : g_app.clients) {
        if (!kv.second->authenticated || kv.first == client->id) continue;
        if (!target.empty() && kv.first != target) continue;
        if (room && !member(*room, kv.first)) continue;
        if (target.empty() && !room) continue;
        enqueue(kv.second, payload);
    }
    return true;
}

static void websocket_session(Conn &c) {
    auto s = std::make_shared<ClientSession>();
    s->wake = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (s->wake < 0) return;
    {
        std::lock_guard<std::mutex> lk(g_app.state_mtx);
        s->num = g_app.next_id++;
        s->id = "u_" + std::to_string(s->num);
        g_app.clients[s->id] = s;
    }
    std::string in;
    size_t compte = 0, octets = 0;
    int messages = 0;
    auto debut = Clock::now(), recu = debut, ping = debut, fenetre = debut;
    bool ok = true;

    while (ok && g_app.running.load() && !s->dead) {
        pollfd p[2] = {{c.fd, POLLIN, 0}, {s->wake, POLLIN, 0}};
        if (!SSL_pending(c.ssl)) poll(p, 2, 1000);
        uint64_t n64;
        if (read(s->wake, &n64, sizeof(n64)) < 0) {}
        while (ok) {
            std::shared_ptr<Payload> m;
            {
                std::lock_guard<std::mutex> lk(s->q_mtx);
                if (s->queue.empty()) break;
                m = s->queue.front();
                s->queue.pop_front();
                s->queued -= m->data.size();
            }
            ok = c.frame(0x1, m->data);
        }
        char buf[65536];
        for (int tour = 0; ok && tour < 16; tour++) {
            ERR_clear_error();
            int n = SSL_read(c.ssl, buf, sizeof(buf));
            if (n > 0) {
                in.append(buf, n);
                octets += n;
                recu = Clock::now();
                continue;
            }
            const int e = SSL_get_error(c.ssl, n);
            ok = e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE;
            break;
        }
        while (ok && in.size() >= 2) {
            const uint8_t *d = reinterpret_cast<const uint8_t *>(in.data());
            const int opcode = d[0] & 0x0F;
            uint64_t len = d[1] & 0x7F;
            const size_t ext = len == 126 ? 2 : len == 127 ? 8 : 0;
            if (!(d[0] & 0x80) || !(d[1] & 0x80)) { ok = false; break; }
            if (in.size() < 6 + ext) break;
            if (ext) {
                len = 0;
                for (size_t i = 0; i < ext; i++) len = (len << 8) | d[2 + i];
            }
            if (len > (s->authenticated ? MAX_FRAME : MAX_BEFORE_JOIN)) { ok = false; break; }
            const size_t total = 6 + ext + size_t(len);
            if (in.size() < total) break;
            std::string body = in.substr(6 + ext, size_t(len));
            for (size_t i = 0; i < body.size(); i++) body[i] ^= d[2 + ext + i % 4];
            in.erase(0, total);
            if (in.capacity() > (4u << 20) && in.size() < (1u << 20)) in.shrink_to_fit();
            if (++messages > MAX_MSGS_10S) ok = false;
            else if (opcode == 0x1) ok = handle_ws_message(s, body);
            else if (opcode == 0x9 && body.size() <= 125) ok = c.frame(0xA, body);
            else if (opcode != 0xA) ok = false;
        }
        g_buffered += in.size() - compte;
        compte = in.size();
        const auto now = Clock::now();
        if (now - fenetre > std::chrono::seconds(10)) { fenetre = now; messages = 0; octets = 0; }
        if (octets > MAX_BYTES_10S || (compte > (1u << 20) && g_buffered > MAX_BUFFERED)) ok = false;
        if (now - recu > std::chrono::seconds(90)) ok = false;
        if (!s->authenticated && now - debut > std::chrono::seconds(10)) ok = false;
        if (ok && now - ping > std::chrono::seconds(30)) { ping = now; ok = c.frame(0x9, ""); }
    }
    g_buffered -= compte;

    bool was_auth;
    {
        std::lock_guard<std::mutex> lk(g_app.state_mtx);
        was_auth = s->authenticated;
        g_app.clients.erase(s->id);
        for (auto it = g_app.rooms.begin(); it != g_app.rooms.end();) {
            RoomInfo &r = it->second;
            if (!r.is_general) {
                r.members.erase(std::remove(r.members.begin(), r.members.end(), s->id), r.members.end());
                if (r.members.empty()) { it = g_app.rooms.erase(it); continue; }
                if (r.creator_id == s->id) r.creator_id = r.members.front();
            }
            ++it;
        }
    }
    if (was_auth) {
        log_console(s->username + " déconnecté " + current_timestamp_compact());
        broadcast_state_all();
    }
}

static bool safe_host(const std::string &h) {
    return !h.empty() && h.size() < 254 &&
           std::all_of(h.begin(), h.end(), [](unsigned char c) { return isalnum(c) || strchr(".-:", c); });
}

static std::map<std::string, std::string> parse_headers(std::istringstream &stream) {
    std::map<std::string, std::string> h;
    std::string line;
    std::getline(stream, line);
    while (std::getline(stream, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string k = line.substr(0, colon), v = line.substr(colon + 1);
        std::transform(k.begin(), k.end(), k.begin(), ::tolower);
        v.erase(0, v.find_first_not_of(" \t"));
        h[k] = v;
    }
    return h;
}

static void respond(Conn &c, const std::string &status, const std::string &type, const std::string &body,
                    const std::string &extra = "") {
    const std::string h = "HTTP/1.1 " + status + "\r\nContent-Type: " + type + "\r\nContent-Length: " + std::to_string(body.size())
        + "\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer"
          "\r\nCross-Origin-Resource-Policy: same-origin\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; "
          "style-src 'self'; img-src 'self' data: blob:; media-src blob:; connect-src 'self'; base-uri 'none'; form-action 'none'; "
          "frame-ancestors 'none'\r\n" + extra + "Connection: close\r\n\r\n";
    if (c.write(h.data(), h.size(), 10) && !body.empty()) c.write(body.data(), body.size(), 10);
}

static void serve_https(Conn &c) {
    const auto fin = Clock::now() + std::chrono::seconds(10);
    for (;;) {
        ERR_clear_error();
        int r = SSL_accept(c.ssl);
        if (r == 1) break;
        if (!c.wait(SSL_get_error(c.ssl, r), fin)) return;
    }
    std::string req;
    char ch;
    while (req.size() < 8192 && (req.size() < 4 || req.compare(req.size() - 4, 4, "\r\n\r\n") != 0)) {
        ERR_clear_error();
        int n = SSL_read(c.ssl, &ch, 1);
        if (n == 1) req += ch;
        else if (!c.wait(SSL_get_error(c.ssl, n), fin)) return;
        if (Clock::now() > fin) return;
    }
    std::istringstream stream(req);
    std::string method, path, version;
    stream >> method >> path >> version;
    auto h = parse_headers(stream);
    if (method != "GET") return respond(c, "405 Method Not Allowed", "text/plain", "405");

    if (strcasecmp(h["upgrade"].c_str(), "websocket") == 0) {
        if (!safe_host(h["host"]) || h["origin"] != "https://" + h["host"] || h["sec-websocket-key"].size() != 24)
            return respond(c, "403 Forbidden", "text/plain", "403");
        const std::string k = h["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        unsigned char sha[SHA_DIGEST_LENGTH], b64[32];
        SHA1(reinterpret_cast<const unsigned char *>(k.data()), k.size(), sha);
        EVP_EncodeBlock(b64, sha, sizeof(sha));
        const std::string hs = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                               "Sec-WebSocket-Accept: " + std::string(reinterpret_cast<char *>(b64)) + "\r\n\r\n";
        if (c.write(hs.data(), hs.size(), 10)) websocket_session(c);
        return;
    }

    path = path.substr(0, path.find('?'));
    if (path == "/" || path == "/tchatservice" || path == "/nuke.chat")
        return respond(c, "302 Found", "text/plain", "", "Location: /nuke.chat/\r\n");
    static const std::map<std::string, std::pair<const char *, const char *>> files = {
        {"/nuke.chat/", {"index.html", "text/html; charset=utf-8"}},
        {"/nuke.chat/index.html", {"index.html", "text/html; charset=utf-8"}},
        {"/nuke.chat/app.js", {"app.js", "application/javascript; charset=utf-8"}},
        {"/nuke.chat/style.css", {"style.css", "text/css; charset=utf-8"}}};
    auto it = files.find(path);
    std::ifstream f;
    if (it != files.end()) f.open(g_app.web_root + "/" + it->second.first, std::ios::binary);
    if (!f.is_open()) return respond(c, "404 Not Found", "text/plain", "404 Not Found");
    std::ostringstream content;
    content << f.rdbuf();
    respond(c, "200 OK", it->second.second, content.str());
}

static void serve_redirect(int fd) {
    timeval t{5, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof(t));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &t, sizeof(t));
    const auto fin = Clock::now() + std::chrono::seconds(10);
    std::string req;
    char ch;
    while (req.size() < 8192 && (req.size() < 4 || req.compare(req.size() - 4, 4, "\r\n\r\n") != 0)) {
        if (recv(fd, &ch, 1, 0) != 1 || Clock::now() > fin) return;
        req += ch;
    }
    std::istringstream stream(req);
    std::string method, path, version;
    stream >> method >> path >> version;
    std::string host = parse_headers(stream)["host"];
    host = host.substr(0, host.find(':'));
    if (!safe_host(host)) host = g_app.lan_ip;
    const std::string r = "HTTP/1.1 301 Moved Permanently\r\nLocation: https://" + host + ":" + std::to_string(g_app.https_port)
                        + "/nuke.chat/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    send(fd, r.data(), r.size(), MSG_NOSIGNAL);
}

static void accept_loop(int listen_fd, bool tls) {
    while (g_app.running.load()) {
        sockaddr_in a{};
        socklen_t len = sizeof(a);
        int fd = accept4(listen_fd, reinterpret_cast<sockaddr *>(&a), &len, SOCK_CLOEXEC | (tls ? SOCK_NONBLOCK : 0));
        if (fd < 0) { if (g_app.running.load()) usleep(100000); continue; }
        char buf[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &a.sin_addr, buf, sizeof(buf));
        const std::string ip = buf;
        {
            std::lock_guard<std::mutex> lk(g_app.conn_mtx);
            if (g_app.conn_fds.size() >= size_t(MAX_CONN) || g_app.per_ip[ip] >= MAX_CONN_PER_IP) { close(fd); continue; }
            g_app.conn_fds.insert(fd);
            g_app.per_ip[ip]++;
        }
        g_app.active++;
        auto travail = [fd, ip, tls] {
            try {
                if (tls) {
                    int un = 1;
                    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &un, sizeof(un));
                    std::unique_ptr<SSL, void (*)(SSL *)> ssl(SSL_new(g_app.ssl_ctx), [](SSL *p) { if (p) SSL_free(p); });
                    if (ssl && SSL_set_fd(ssl.get(), fd) == 1) {
                        Conn c{fd, ssl.get()};
                        serve_https(c);
                        SSL_shutdown(ssl.get());
                    }
                } else {
                    serve_redirect(fd);
                }
            } catch (const std::exception &) {}
            {
                std::lock_guard<std::mutex> lk(g_app.conn_mtx);
                g_app.conn_fds.erase(fd);
                if (--g_app.per_ip[ip] <= 0) g_app.per_ip.erase(ip);
                close(fd);
            }
            g_app.active--;
        };
        try { std::thread(travail).detach(); }
        catch (const std::exception &) {
            std::lock_guard<std::mutex> lk(g_app.conn_mtx);
            g_app.conn_fds.erase(fd);
            g_app.per_ip[ip]--;
            close(fd);
            g_app.active--;
        }
    }
}

static int create_bound_listener(const char *ip_str, int port) {
    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) return -1;
    int opt = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    if (inet_pton(AF_INET, ip_str, &addr.sin_addr) <= 0) {
        close(sfd);
        return -1;
    }

    if (bind(sfd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
        close(sfd);
        return -1;
    }
    if (listen(sfd, 64) < 0) {
        close(sfd);
        return -1;
    }
    return sfd;
}

static bool start_server() {
    if (g_app.running.load()) return true;

    std::string ssl_err;
    if (!init_openssl_dyn(ssl_err)) {
        log_console("[ERREUR TLS] " + ssl_err);
        return false;
    }

    g_app.lan_ip = detect_lan_ip();
    if (!ensure_self_signed_cert()) {
        return false;
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) {
        log_console("[ERREUR TLS] Impossible d'initialiser SSL_CTX.");
        return false;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (SSL_CTX_use_certificate_chain_file(ctx, g_app.cert_file.c_str()) <= 0 ||
        SSL_CTX_use_PrivateKey_file(ctx, g_app.key_file.c_str(), SSL_FILETYPE_PEM) <= 0) {
        SSL_CTX_free(ctx);
        log_console("[ERREUR TLS] Chargement certificat/clé impossible.");
        return false;
    }
    g_app.ssl_ctx = ctx;

    int h_fd = create_bound_listener("0.0.0.0", g_app.http_port);
    if (h_fd < 0) {
        log_console("[ERREUR] Impossible d'écouter sur le port HTTP " + std::to_string(g_app.http_port) + ".");
        SSL_CTX_free(ctx);
        g_app.ssl_ctx = nullptr;
        return false;
    }

    int lo_fd = create_bound_listener("127.0.0.1", g_app.https_port);
    if (lo_fd < 0) {
        log_console("[ERREUR] Impossible d'écouter sur 127.0.0.1:" + std::to_string(g_app.https_port) + ".");
        close(h_fd);
        SSL_CTX_free(ctx);
        g_app.ssl_ctx = nullptr;
        return false;
    }

    int lan_fd = -1;
    if (g_app.lan_ip != "127.0.0.1") {
        lan_fd = create_bound_listener(g_app.lan_ip.c_str(), g_app.https_port);
        if (lan_fd < 0) {
            log_console("[ERREUR] Impossible d'écouter sur " + g_app.lan_ip + ":" + std::to_string(g_app.https_port) + ".");
            close(lo_fd);
            close(h_fd);
            SSL_CTX_free(ctx);
            g_app.ssl_ctx = nullptr;
            return false;
        }
    }

    {
        std::lock_guard<std::mutex> lk(g_app.state_mtx);
        g_app.clients.clear();
        g_app.rooms.clear();
        RoomInfo gen;
        gen.id = "general";
        gen.name = "salon général";
        gen.creator_id = "system";
        gen.is_general = true;
        g_app.rooms["general"] = std::move(gen);
    }

    g_app.http_fd = h_fd;
    g_app.https_fd_lo = lo_fd;
    g_app.https_fd_lan = lan_fd;
    g_app.running.store(true);

    g_app.http_thread = std::thread(accept_loop, h_fd, false);
    g_app.https_lo_thread = std::thread(accept_loop, lo_fd, true);
    if (lan_fd >= 0) {
        g_app.https_lan_thread = std::thread(accept_loop, lan_fd, true);
    }

    log_console("Redirection HTTP :" + std::to_string(g_app.http_port) + " -> HTTPS :" + std::to_string(g_app.https_port) + " active");
    log_console("HTTPS actif sur https://127.0.0.1:" + std::to_string(g_app.https_port) + "/nuke.chat/");
    if (lan_fd >= 0) {
        log_console("HTTPS actif sur https://" + g_app.lan_ip + ":" + std::to_string(g_app.https_port) + "/nuke.chat/");
    }
    return true;
}

static void stop_server() {
    if (!g_app.running.load()) return;
    g_app.running.store(false);

    auto close_sock = [](int &fd) {
        if (fd >= 0) {
            shutdown(fd, SHUT_RDWR);
            close(fd);
            fd = -1;
        }
    };
    close_sock(g_app.http_fd);
    close_sock(g_app.https_fd_lo);
    close_sock(g_app.https_fd_lan);

    if (g_app.http_thread.joinable()) g_app.http_thread.join();
    if (g_app.https_lo_thread.joinable()) g_app.https_lo_thread.join();
    if (g_app.https_lan_thread.joinable()) g_app.https_lan_thread.join();

    {
        std::lock_guard<std::mutex> lk(g_app.conn_mtx);
        for (int fd : g_app.conn_fds) shutdown(fd, SHUT_RDWR);
    }
    while (g_app.active.load() > 0) usleep(20000);
    {
        std::lock_guard<std::mutex> lk(g_app.state_mtx);
        g_app.clients.clear();
        g_app.rooms.clear();
    }

    if (g_app.ssl_ctx) {
        SSL_CTX_free(g_app.ssl_ctx);
        g_app.ssl_ctx = nullptr;
    }
    log_console("Serveur arrêté.");
}

static void install_gtk_icon_and_desktop(bool write_desktop_file) {
    const char *data_dir = g_get_user_data_dir();
    if (!data_dir || !*data_dir) return;

    const struct { const char *res; const char *sub; } sizes[] = {
        {"/fr/local/nuke_chat_gtk/icon_64.png",  "/icons/hicolor/64x64/apps"},
        {"/fr/local/nuke_chat_gtk/icon_128.png", "/icons/hicolor/128x128/apps"},
        {"/fr/local/nuke_chat_gtk/icon.png",     "/icons/hicolor/256x256/apps"}
    };

    for (const auto &s : sizes) {
        std::string dir = std::string(data_dir) + s.sub;
        g_mkdir_with_parents(dir.c_str(), 0755);
        std::string dest = dir + "/fr.local.nuke_chat_gtk.png";
        GBytes *bytes = g_resources_lookup_data(s.res, G_RESOURCE_LOOKUP_FLAGS_NONE, nullptr);
        if (bytes) {
            gsize len = 0;
            const void *data = g_bytes_get_data(bytes, &len);
            g_file_set_contents(dest.c_str(), static_cast<const char *>(data),
                                static_cast<gssize>(len), nullptr);
            g_bytes_unref(bytes);
        }
    }

    std::string hicolor_root = std::string(data_dir) + "/icons/hicolor";
    const gchar *cache_argv[] = {"gtk-update-icon-cache", "-f", "-t", hicolor_root.c_str(), nullptr};
    g_spawn_sync(nullptr, const_cast<gchar **>(cache_argv), nullptr,
                 static_cast<GSpawnFlags>(G_SPAWN_SEARCH_PATH | G_SPAWN_STDOUT_TO_DEV_NULL | G_SPAWN_STDERR_TO_DEV_NULL),
                 nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);

    if (write_desktop_file) {
        std::string apps_dir = std::string(data_dir) + "/applications";
        g_mkdir_with_parents(apps_dir.c_str(), 0755);

        std::string exe_path = g_app.base_dir + "/nuke_chat_gtk";
        char self_exe[4096] = {0};
        ssize_t n = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1);
        if (n > 0) exe_path.assign(self_exe, static_cast<size_t>(n));

        std::string desktop_path = apps_dir + "/fr.local.nuke_chat_gtk.desktop";
        std::string content =
            "[Desktop Entry]\n"
            "Version=1.0\n"
            "Type=Application\n"
            "Name=Nuke.Chat Server (GTK)\n"
            "Comment=Nuke Chat v1.0 - ..::Crius::..\n"
            "Exec=" + exe_path + "\n"
            "Path=" + g_app.base_dir + "\n"
            "Icon=fr.local.nuke_chat_gtk\n"
            "Terminal=false\n"
            "Categories=Network;Chat;\n"
            "StartupWMClass=fr.local.nuke_chat_gtk\n";

        g_file_set_contents(desktop_path.c_str(), content.c_str(),
                            static_cast<gssize>(content.size()), nullptr);
        chmod(desktop_path.c_str(), 0755);
    }
}

static void open_url_in_browser(const std::string &url) {
    // 1. Repli xdg-open / gio open fiable même sans portail D-Bus actif
    const gchar *argv_xdg[] = {"xdg-open", url.c_str(), nullptr};
    if (g_spawn_async(nullptr, const_cast<gchar **>(argv_xdg), nullptr, G_SPAWN_SEARCH_PATH, nullptr, nullptr, nullptr, nullptr)) {
        return;
    }
    const gchar *argv_gio[] = {"gio", "open", url.c_str(), nullptr};
    if (g_spawn_async(nullptr, const_cast<gchar **>(argv_gio), nullptr, G_SPAWN_SEARCH_PATH, nullptr, nullptr, nullptr, nullptr)) {
        return;
    }
    // 2. Fallback GTK4
    GtkUriLauncher *launcher = gtk_uri_launcher_new(url.c_str());
    gtk_uri_launcher_launch(launcher, GTK_WINDOW(g_gtk_window), nullptr, nullptr, nullptr);
    g_object_unref(launcher);
}

static void on_shortcut_clicked(GtkButton *, gpointer) {
    install_gtk_icon_and_desktop(true);
    log_console("[SHORTCUT] Raccourci .desktop créé/mis à jour (~/.local/share/applications/fr.local.nuke_chat_gtk.desktop)");
}

static void on_toggle_clicked(GtkButton *, gpointer) {
    if (!g_app.running.load()) {
        if (start_server()) {
            gtk_button_set_label(GTK_BUTTON(g_gtk_toggle_btn), "Arrêter");
            gtk_label_set_markup(GTK_LABEL(g_gtk_status_label),
                                 "<span foreground=\"#2ea043\" weight=\"bold\">● Serveur en ligne</span>");
        }
    } else {
        stop_server();
        gtk_button_set_label(GTK_BUTTON(g_gtk_toggle_btn), "Lancer");
        gtk_label_set_markup(GTK_LABEL(g_gtk_status_label),
                             "<span foreground=\"#cf222e\" weight=\"bold\">● Serveur hors ligne</span>");
    }
}

static void on_activate(GtkApplication *app, gpointer) {
    install_gtk_icon_and_desktop(false);

    GtkIconTheme *theme = gtk_icon_theme_get_for_display(gdk_display_get_default());
    std::string user_icons = std::string(g_get_user_data_dir()) + "/icons";
    gtk_icon_theme_add_search_path(theme, user_icons.c_str());
    gtk_icon_theme_add_resource_path(theme, "/fr/local/nuke_chat_gtk");
    gtk_window_set_default_icon_name("fr.local.nuke_chat_gtk");

    g_gtk_window = gtk_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(g_gtk_window), "Nuke Chat v1.0 - ..::Crius::..");
    gtk_window_set_icon_name(GTK_WINDOW(g_gtk_window), "fr.local.nuke_chat_gtk");
    gtk_window_set_default_size(GTK_WINDOW(g_gtk_window), 700, 430);

    GtkWidget *root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_margin_top(root, 14);
    gtk_widget_set_margin_bottom(root, 14);
    gtk_widget_set_margin_start(root, 14);
    gtk_widget_set_margin_end(root, 14);
    gtk_window_set_child(GTK_WINDOW(g_gtk_window), root);

    GtkWidget *top_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);

    GdkTexture *logo_tex = gdk_texture_new_from_resource("/fr/local/nuke_chat_gtk/icon.png");
    GtkWidget *logo_img = gtk_image_new_from_paintable(GDK_PAINTABLE(logo_tex));
    gtk_image_set_pixel_size(GTK_IMAGE(logo_img), 32);
    g_object_unref(logo_tex);
    gtk_box_append(GTK_BOX(top_bar), logo_img);

    GtkWidget *shortcut_btn = gtk_button_new_with_label("Shortcut");
    gtk_widget_set_size_request(shortcut_btn, 95, 36);
    g_signal_connect(shortcut_btn, "clicked", G_CALLBACK(on_shortcut_clicked), nullptr);
    gtk_box_append(GTK_BOX(top_bar), shortcut_btn);

    g_gtk_toggle_btn = gtk_button_new_with_label("Lancer");
    gtk_widget_set_size_request(g_gtk_toggle_btn, 110, 36);
    gtk_widget_add_css_class(g_gtk_toggle_btn, "suggested-action");
    g_signal_connect(g_gtk_toggle_btn, "clicked", G_CALLBACK(on_toggle_clicked), nullptr);

    g_gtk_status_label = gtk_label_new(nullptr);
    gtk_label_set_markup(GTK_LABEL(g_gtk_status_label),
                         "<span foreground=\"#cf222e\" weight=\"bold\">● Serveur hors ligne</span>");

    g_app.lan_ip = detect_lan_ip();
    std::string lan_url = "https://" + g_app.lan_ip + ":" + std::to_string(g_app.https_port) + "/nuke.chat/";
    g_gtk_url_label = gtk_button_new();
    gtk_button_set_has_frame(GTK_BUTTON(g_gtk_url_label), FALSE);
    gtk_widget_set_cursor_from_name(g_gtk_url_label, "pointer");
    gtk_widget_set_tooltip_text(g_gtk_url_label, "Cliquer pour copier l'URL dans le presse-papiers et l'ouvrir dans le navigateur");
    gtk_widget_set_hexpand(g_gtk_url_label, TRUE);
    gtk_widget_set_halign(g_gtk_url_label, GTK_ALIGN_END);

    GtkWidget *url_lbl_widget = gtk_label_new(nullptr);
    std::string markup = "<span foreground=\"#3b82f6\" underline=\"single\">" + lan_url + "</span>";
    gtk_label_set_markup(GTK_LABEL(url_lbl_widget), markup.c_str());
    gtk_button_set_child(GTK_BUTTON(g_gtk_url_label), url_lbl_widget);

    auto *url_copy = new std::string(lan_url);
    g_signal_connect_data(g_gtk_url_label, "clicked", G_CALLBACK(+[](GtkButton *, gpointer data) {
        const auto *url = static_cast<const std::string *>(data);
        if (!url || url->empty()) return;
        if (GdkDisplay *display = gdk_display_get_default()) {
            if (GdkClipboard *cb = gdk_display_get_clipboard(display)) {
                gdk_clipboard_set_text(cb, url->c_str());
            }
        }
        log_console("[URL] Copiée dans le presse-papiers et ouverte : " + *url);
        open_url_in_browser(*url);
    }), url_copy, +[](gpointer data, GClosure *) {
        delete static_cast<std::string *>(data);
    }, GConnectFlags(0));

    gtk_box_append(GTK_BOX(top_bar), g_gtk_toggle_btn);
    gtk_box_append(GTK_BOX(top_bar), g_gtk_status_label);
    gtk_box_append(GTK_BOX(top_bar), g_gtk_url_label);
    gtk_box_append(GTK_BOX(root), top_bar);

    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_widget_set_vexpand(scroll, TRUE);
    g_gtk_console_view = GTK_TEXT_VIEW(gtk_text_view_new());
    gtk_text_view_set_editable(g_gtk_console_view, FALSE);
    gtk_text_view_set_cursor_visible(g_gtk_console_view, FALSE);
    gtk_text_view_set_monospace(g_gtk_console_view, TRUE);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), GTK_WIDGET(g_gtk_console_view));
    gtk_box_append(GTK_BOX(root), scroll);

    gtk_window_present(GTK_WINDOW(g_gtk_window));
}

int main(int argc, char *argv[]) {
    g_app.base_dir = get_executable_dir();
    g_app.web_root = g_app.base_dir + "/nuke.chat";
    g_app.cert_file = g_app.base_dir + "/certs/cert.pem";
    g_app.key_file  = g_app.base_dir + "/certs/key.pem";
    signal(SIGPIPE, SIG_IGN);

    // Écrase systématiquement le dossier nuke.chat et extrait les fichiers web à jour dès le lancement
    ensure_portable_web_files();

    if (argc > 1) {
        int p_https = std::atoi(argv[1]);
        if (p_https > 0 && p_https < 65536) g_app.https_port = p_https;
    }
    if (argc > 2) {
        int p_http = std::atoi(argv[2]);
        if (p_http > 0 && p_http < 65536) g_app.http_port = p_http;
    }

    GtkApplication *app = gtk_application_new("fr.local.nuke_chat_gtk", G_APPLICATION_DEFAULT_FLAGS);
    g_signal_connect(app, "activate", G_CALLBACK(on_activate), nullptr);
    int status = g_application_run(G_APPLICATION(app), argc, argv);
    stop_server();
    g_object_unref(app);
    return status;
}

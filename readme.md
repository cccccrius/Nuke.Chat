# 🚀 Nuke.Chat

**Nuke.Chat** est un serveur de messagerie locale (LAN) léger, sécurisé et entièrement portable, accompagné d'une interface web moderne. Conçu pour fonctionner sans droits administrateur ni base de données externe, il déploie automatiquement ses propres ressources web et certificats TLS dans un dossier local `nuke.chat/`.

---

## ✨ Fonctionnalités principales

### 🖥️ Serveur natif portable (C++17 — Qt6 & GTK4)
* **Deux interfaces natives au choix** : compile simultanément un binaire **Qt6** (`nuke_chat_qt`) et un binaire **GTK4** (`nuke_chat_gtk`) intégrés avec l'icône officielle.
* **100 % autonome et portable** : le binaire embarque les ressources web (`index.html`, `style.css`, `app.js`). Au démarrage, il crée automatiquement le dossier `nuke.chat/` ainsi que les certificats TLS autosignés s'ils sont absents, sans jamais écraser vos fichiers personnalisés existants.
* **Sans droits administrateur** : écoute par défaut sur les ports non privilégiés **8443** (HTTPS/WSS sur l'IP LAN et `127.0.0.1`) et **8080** (redirection HTTP automatique vers HTTPS).
* **Intégration bureau en un clic** : bouton *Shortcut* permettant de générer et mettre à jour silencieusement le lanceur `.desktop` et les icônes dans le profil utilisateur (`~/.local/share/`).
* **Journalisation minimale** : console temps réel affichant uniquement les connexions et déconnexions au format `USER / IP connecté AAAAMMJJ_HHMMSS` et `USER / IP déconnecté AAAAMMJJ_HHMMSS`.

### 💬 Plateforme Web (`nuke.chat/`)
* **Chiffrement de bout en bout (E2EE) & compression** :
  * *Tchats directs* : échange de clés **ECDH P-256**, chiffrement **AES-GCM 256 bits** via l'API native WebCrypto, et canal pair-à-pair **WebRTC DataChannel** sur le réseau local (avec repli WebSocket sécurisé).
  * *Salons* : chiffrement AES-GCM 256 bits par salon et compression **Deflate** (`CompressionStream` / `DecompressionStream`) pour réduire la bande passante sans surcharger le processeur.
* **Salons & discussions directes** :
  * Connexion instantanée par simple saisie d'un pseudonyme.
  * `# salon général` accessible à tous dès l'arrivée.
  * Création de salons privés (jusqu'à **10 utilisateurs** maximum), invitation de membres connectés par le créateur, et possibilité de quitter un salon à tout moment.
* **Partage de fichiers et médias** : envoi et téléchargement de fichiers, images, vidéos et pistes audio avec prévisualisation intégrée.
* **Interface adaptable & trois thèmes** :
  * Bandeau de notifications cliquable en haut (`SALON / USER / MESSAGE`) redimensionnable verticalement (jusqu'à 1/3 de l'écran).
  * Colonne latérale redimensionnable horizontalement (utilisateurs en haut, salons en bas, jusqu'à 1/3 de l'écran).
  * Sélecteur de thème en haut à droite : **Actuel** (bleu nuit), **Sombre** (noir pur `#000000`) et **Clair**.
  * Popup *À propos* accessible en cliquant sur le logo central (`Nuke.Chat v1.0 par Cyb9617`).

---

## 🛠️ Prérequis & Compilation (Debian / Ubuntu)

Le script `build.sh` vérifie et installe automatiquement les dépendances nécessaires (`build-essential`, `cmake`, `pkg-config`, `libssl-dev`, `libjson-glib-dev`, `libgtk-4-dev`, `qt6-base-dev`) avant de compiler les deux binaires :

```bash
chmod +x build.sh
./build.sh
```

À l'issue de la compilation, les deux exécutables autonomes sont créés à la racine du projet :
* `./nuke_chat_qt` (interface Qt6)
* `./nuke_chat_gtk` (interface GTK4)

---

## 🚀 Utilisation

1. **Déployer n'importe où** : copiez simplement `nuke_chat_qt` (ou `nuke_chat_gtk`) dans le répertoire de votre choix (clé USB, dossier personnel, serveur LAN).
2. **Lancer le serveur** : démarrez l'exécutable, puis cliquez sur **Lancer** :
   * Le dossier `nuke.chat/` est créé automatiquement avec les fichiers de l'application web et le certificat TLS autosigné (`cert.pem` / `key.pem`).
   * Optionnel : cliquez sur **Shortcut** pour installer le raccourci dans le menu d'applications de votre session Linux.
3. **Rejoindre le tchat** : ouvrez votre navigateur sur `https://<IP_DU_SERVEUR>:8443/nuke.chat/` (ou `https://127.0.0.1:8443/nuke.chat/` en local), acceptez l'avertissement lié au certificat autosigné, renseignez votre nom et cliquez sur **Entrer**.

### Ports personnalisés
Vous pouvez surcharger les ports HTTPS et HTTP par défaut en ligne de commande :
```bash
./nuke_chat_qt [port_https] [port_http]
# Exemple :
./nuke_chat_qt 9443 9080
```

---

## 🔒 Confidentialité & Architecture

* **Zéro base de données** : aucune conversation ni aucun fichier partagé n'est conservé sur le disque du serveur. L'état des salons et des utilisateurs vit exclusivement en mémoire vive (RAM) et est purgé à l'arrêt du serveur.
* **Relais aveugle** : le serveur relaie des charges utiles déjà compressées et chiffrées côté client.

---

## 👤 Auteur

**Nuke.Chat v1.0** par **Cyb9617**
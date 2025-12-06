# 🔄 Config Converter Online

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Version](https://img.shields.io/badge/version-1.0.0-green.svg)
![Offline Capable](https://img.shields.io/badge/offline-capable-success.svg)

**Config Converter Online** is a powerful, lightweight, and **100% client-side** tool designed to convert proxy configurations between various formats. It bridges the gap between simple share links (like `vmess://`, `ss://`) and complex configuration formats like **Sing-box JSON** and **YAML**.

Built with a modern, responsive dark-themed UI, it ensures a seamless experience for managing your V2Ray/Xray/Sing-box configurations.

## ✨ Key Features

- **🛡️ 100% Offline & Secure**: All conversions happen locally in your browser. No data is sent to any server.
- **🔄 Multi-Format Conversion**: Convert effortlessly between **Share Links**, **Sing-box JSON**, and **YAML**.
- **🔌 Extensive Protocol Support**: Supports modern protocols including **Hysteria 2**, **TUIC**, **VLESS**, **Trojan**, and more.
- **🧩 Smart Parsing**: Automatically detects input types and handles complex parameters (Transport, TLS, Reality, etc.).
- **🎨 Modern UI**: Clean, dark-themed interface designed for readability and ease of use.

## 🚀 Supported Protocols

| Protocol | Share Link | JSON/YAML Support | Notes |
|----------|------------|-------------------|-------|
| **Shadowsocks** | `ss://` | ✅ | Supports SIP002 & Legacy formats |
| **VMess** | `vmess://` | ✅ | Full transport support (WS, TCP, etc.) |
| **VLESS** | `vless://` | ✅ | Supports Reality, XTLS Flow, GRPC |
| **Trojan** | `trojan://` | ✅ | Full parameter support (Path, Host, FP) |
| **Hysteria 2** | `hy2://` | ✅ | Supports Obfs, Insecure, Sni |
| **TUIC** | `tuic://` | ✅ | Native implementation |
| **Trojan-Go** | `trojan-go://` | ✅ | |
| **Hysteria** | `hy://` | ✅ | Legacy Hysteria 1 support |
| **Naive** | `naive+https://` | ✅ | |
| **WireGuard** | `wg://` | ✅ | Basic parsing |
| **SSH** | `ssh://` | ✅ | |

## 📦 Installation & Usage

### Online Use
Simply host the files on any static web server (GitHub Pages, Vercel, Netlify) or open `index.html` directly in your browser.

### 🏠 Offline Setup (Recommended)
For a completely air-gapped or offline experience:

1.  Clone or download this repository.
2.  Download the **js-yaml** library:
    -   [Download js-yaml.min.js](https://cdnjs.cloudflare.com/ajax/libs/js-yaml/4.1.0/js-yaml.min.js)
3.  Place `js-yaml.min.js` in the project folder (next to `index.html`).
4.  Edit `index.html` to use the local script:
    ```html
    <!-- Change this line -->
    <script src="https://cdnjs.cloudflare.com/ajax/libs/js-yaml/4.1.0/js-yaml.min.js"></script>
    <!-- To this -->
    <script src="js-yaml.min.js"></script>
    ```
5.  Open `index.html` in your browser. Done!

## 🛠️ How to Use

1.  **Input**: Paste your configuration into the top box.
    -   *Supported Inputs*: `ss://`, `vmess://`, `vless://`, `trojan://`, `hy2://`, `tuic://`, JSON, YAML.
2.  **Select Types**:
    -   **Input Type**: Usually "Manual / Sharelink" (or select JSON/YAML if pasting a full config).
    -   **Output Type**: Choose your desired target format (e.g., "JSON" for Sing-box).
3.  **Convert**: Click the **Convert ⬇** button.
4.  **Copy**: Use the "Copy to Clipboard" button to grab your result.

## 🤝 Contributing

Contributions are welcome! If you find a bug or want to add support for a new protocol:

1.  Fork the repository.
2.  Create a new branch (`git checkout -b feature/AmazingFeature`).
3.  Commit your changes (`git commit -m 'Add some AmazingFeature'`).
4.  Push to the branch (`git push origin feature/AmazingFeature`).
5.  Open a Pull Request.

## 📄 License

Distributed under the MIT License. See `LICENSE` for more information.

---
*Made with ❤️ for the Open Internet.*

/**
 * Config Converter Online
 * Version: 1.0.0
 * Author: LooPaz & Antigravity
 */
document.addEventListener('DOMContentLoaded', () => {
    // UI Elements
    const inputEl = document.getElementById('input');
    const outputEl = document.getElementById('output');
    const inputTypeEl = document.getElementById('inputType');
    const outputTypeEl = document.getElementById('outputType');
    const convertBtn = document.getElementById('convertBtn');
    const copyBtn = document.getElementById('copyBtn');

    // Main Conversion Handler
    convertBtn.addEventListener('click', () => {
        try {
            const input = inputEl.value.trim();
            const inputType = inputTypeEl.value;
            const outputType = outputTypeEl.value;

            if (!input) {
                alert('Please enter a configuration.');
                return;
            }

            // Smart Detection: Auto-detect input type if manual/sharelink is selected but it looks like JSON/YAML
            let effectiveInputType = inputType;
            if (inputType === 'manual') {
                if (input.startsWith('{')) effectiveInputType = 'json';
                else if (input.includes('outbounds:')) effectiveInputType = 'yaml';
            }

            const result = convertConfig(input, effectiveInputType, outputType);
            outputEl.value = result;
        } catch (e) {
            console.error(e);
            outputEl.value = 'Error: ' + e.message;
        }
    });

    // Copy to Clipboard Handler
    copyBtn.addEventListener('click', () => {
        outputEl.select();
        document.execCommand('copy');
        const originalText = copyBtn.innerText;
        copyBtn.innerText = 'Copied!';
        setTimeout(() => copyBtn.innerText = originalText, 2000);
    });
});

// --- Core Conversion Logic ---

function convertConfig(input, inputType, outputType) {
    const types = ['manual', 'sharelink', 'json', 'yaml'];
    // Normalize 'sharelink' to 'manual' for internal processing
    if (inputType === 'sharelink') inputType = 'manual';
    if (outputType === 'sharelink') outputType = 'manual';

    if (!types.includes(inputType) && inputType !== 'manual') {
        // Validation could go here
    }

    // --- Protocol Parsers Map ---
    const parsers = {
        ss: parseShadowsocks,
        vmess: parseVMess,
        vless: parseVLESS,
        trojan: parseTrojan,
        trojango: parseTrojanGo,
        hysteria: parseHysteria,
        hysteria2: parseHysteria2,
        tuic: parseTUIC,
        naive: parseNaive,
        mieru: parseMieru,
        shadowtls: parseShadowTLS,
        anytls: parseAnyTLS,
        ssh: parseSSH,
        wireguard: parseWireGuard
    };

    // --- Parser Functions ---

    // Detect protocol from link prefix and call appropriate parser
    function parseManual(link) {
        const protocol = detectProtocol(link);
        if (!parsers[protocol]) throw new Error(`Unsupported protocol: ${protocol}`);
        return parsers[protocol](link);
    }

    function detectProtocol(link) {
        if (link.startsWith('ss://')) return 'ss';
        if (link.startsWith('vmess://')) return 'vmess';
        if (link.startsWith('vless://')) return 'vless';
        if (link.startsWith('trojan://')) return 'trojan';
        if (link.startsWith('hy://')) return 'hysteria';
        if (link.startsWith('hy2://')) return 'hysteria2';
        if (link.startsWith('tuic://')) return 'tuic';
        if (link.startsWith('naive+https://')) return 'naive';
        if (link.startsWith('mieru://')) return 'mieru';
        if (link.startsWith('stls://')) return 'shadowtls';
        if (link.startsWith('tls://')) return 'anytls';
        if (link.startsWith('ssh://')) return 'ssh';
        if (link.startsWith('wg://')) return 'wireguard';
        throw new Error('Unknown protocol');
    }

    // Helper: Extract 'remark' or name from URL hash or query params
    function getRemark(link) {
        try {
            const url = new URL(link);
            if (url.hash) return decodeURIComponent(url.hash.substring(1));
            if (url.searchParams.has('remark')) return decodeURIComponent(url.searchParams.get('remark'));
        } catch (e) {
            // Fallback for non-standard URLs like ss://
            if (link.includes('#')) return decodeURIComponent(link.split('#')[1]);
            if (link.includes('remark=')) {
                const match = link.match(/remark=([^&]+)/);
                if (match) return decodeURIComponent(match[1]);
            }
        }
        return '';
    }

    // Shadowsocks Parser (Supports SIP002 & Legacy)
    function parseShadowsocks(link) {
        let safeLink = link.replace('ss://', '');
        if (safeLink.includes('#')) safeLink = safeLink.split('#')[0];
        if (safeLink.includes('?')) safeLink = safeLink.split('?')[0];

        let method, password, server, server_port;

        // Check for SIP002 format: ss://base64(method:password)@server:port
        if (safeLink.includes('@')) {
            const lastAt = safeLink.lastIndexOf('@');
            const userInfoB64 = safeLink.substring(0, lastAt);
            const serverPort = safeLink.substring(lastAt + 1);

            try {
                // Decode user info (method:password)
                const userInfo = atob(userInfoB64.replace(/-/g, '+').replace(/_/g, '/'));
                const parts = userInfo.split(':');
                method = parts[0];
                password = parts.slice(1).join(':'); // Password might contain ':'
            } catch (e) {
                return { type: 'shadowsocks', name: 'Base64 Error: ' + e.message };
            }

            // Parse server:port
            const lastColon = serverPort.lastIndexOf(':');
            server = serverPort.substring(0, lastColon);
            // Remove brackets if IPv6
            if (server.startsWith('[') && server.endsWith(']')) {
                server = server.substring(1, server.length - 1);
            }
            server_port = parseInt(serverPort.substring(lastColon + 1));

        } else {
            // Legacy format: ss://base64(method:password@server:port)
            let decodedStr;
            try {
                decodedStr = atob(safeLink.replace(/-/g, '+').replace(/_/g, '/'));
            } catch (e) {
                return { type: 'shadowsocks', name: 'Base64 Error: ' + e.message };
            }

            const match = decodedStr.match(/^(.*?):(.*?)@(.*?):(\d+)$/);
            if (match) {
                method = match[1];
                password = match[2];
                server = match[3];
                server_port = parseInt(match[4]);
            } else {
                return { type: 'shadowsocks', name: 'Parse Error: Invalid Legacy Format' };
            }
        }

        return {
            type: 'shadowsocks',
            method,
            password,
            server,
            server_port,
            name: getRemark(link)
        };
    }

    // VMess Parser (Base64 JSON)
    function parseVMess(link) {
        const b64 = link.replace('vmess://', '');
        const config = JSON.parse(atob(b64));
        return {
            type: 'vmess',
            server: config.add,
            server_port: parseInt(config.port),
            uuid: config.id,
            alterId: parseInt(config.aid),
            cipher: config.scy,
            network: config.net,
            tls: config.tls === 'tls',
            wsPath: config.path,
            wsHost: config.host,
            name: config.ps
        };
    }

    // VLESS Parser
    function parseVLESS(link) {
        const url = new URL(link);
        const params = url.searchParams;
        return {
            type: 'vless',
            server: url.hostname,
            server_port: parseInt(url.port),
            uuid: url.username,
            flow: params.get('flow'),
            encryption: params.get('encryption') || 'none',
            network: params.get('type') || 'tcp',
            tls: params.get('security') === 'tls',
            wsPath: params.get('path'),
            wsHost: params.get('host'),
            name: getRemark(link)
        };
    }

    // Trojan Parser (Supports extended params)
    function parseTrojan(link) {
        const url = new URL(link);
        const params = url.searchParams;
        return {
            type: 'trojan',
            server: url.hostname,
            server_port: parseInt(url.port),
            password: url.username,
            sni: params.get('sni'),
            alpn: params.get('alpn')?.split(','),
            network: params.get('type') || 'tcp',
            security: params.get('security') || 'tls',
            wsPath: params.get('path'),
            wsHost: params.get('host'),
            flow: params.get('flow'),
            fp: params.get('fp'),
            pbk: params.get('pbk'),
            sid: params.get('sid'),
            allowInsecure: params.get('allowInsecure') === '1',
            name: getRemark(link)
        };
    }

    // Trojan-Go specific
    function parseTrojanGo(link) {
        return parseTrojan(link);
    }

    // Hysteria Parser (v1)
    function parseHysteria(link) {
        const match = link.match(/^hy:\/\/([a-zA-Z0-9+\/]+)@([^:]+):(\d+)(\/\?(.*))?$/);
        if (match) {
            const [, password, server, port, queryStr] = match;
            const params = new URLSearchParams(queryStr || '');
            return {
                type: 'hysteria',
                server, server_port: parseInt(port),
                password, auth: params.get('auth'),
                obfs: params.get('obfs'),
                name: getRemark(link)
            };
        }
        try {
            const url = new URL(link);
            return {
                type: 'hysteria',
                server: url.hostname,
                server_port: parseInt(url.port),
                password: url.username,
                name: getRemark(link)
            }
        } catch (e) { }
        throw new Error('Invalid hysteria format');
    }

    // Hysteria 2 Parser
    function parseHysteria2(link) {
        try {
            const url = new URL(link);
            const params = url.searchParams;
            return {
                type: 'hysteria2',
                server: url.hostname,
                server_port: parseInt(url.port),
                password: url.username,
                obfs: {
                    type: params.get('obfs') || undefined,
                    password: params.get('obfs-password') || undefined
                },
                tls: {
                    enabled: true,
                    insecure: params.get('insecure') === '1',
                    alpn: ['h3']
                },
                name: getRemark(link)
            };
        } catch (e) {
            // Handle alternative format
            const match = link.match(/^hy2:\/\/([a-zA-Z0-9+\/]+)@([^:]+):(\d+)(\/\?(.*))?$/);
            if (!match) throw new Error('Invalid hy2 format');

            const [, password, server, port, queryStr] = match;
            const params = new URLSearchParams(queryStr || '');

            return {
                type: 'hysteria2',
                server, server_port: parseInt(port),
                password,
                obfs: {
                    type: params.get('obfs') || undefined,
                    password: params.get('obfs-password') || undefined
                },
                tls: {
                    enabled: true,
                    insecure: params.get('insecure') === '1',
                    alpn: ['h3']
                },
                name: getRemark(link)
            };
        }
    }

    // TUIC Parser
    function parseTUIC(link) {
        const url = new URL(link);
        const params = url.searchParams;
        return {
            type: 'tuic',
            server: url.hostname,
            server_port: parseInt(url.port),
            uuid: url.username,
            password: params.get('password'),
            congestion: params.get('congestion-control'),
            udp_relay: params.get('udp-relay-mode') === 'native',
            name: getRemark(link)
        };
    }

    // Naive Parser
    function parseNaive(link) {
        const url = new URL(link.replace('naive+https://', 'https://'));
        return {
            type: 'naive',
            server: url.hostname,
            server_port: parseInt(url.port),
            username: url.username,
            password: url.password,
            name: getRemark(link)
        };
    }

    // Other Parsers (Basic)
    function parseMieru(link) { return { type: 'mieru', raw: link, name: getRemark(link) }; }
    function parseShadowTLS(link) { return { type: 'shadowtls', raw: link, name: getRemark(link) }; }
    function parseAnyTLS(link) { return { type: 'anytls', raw: link, name: getRemark(link) }; }
    function parseSSH(link) { return { type: 'ssh', raw: link, name: getRemark(link) }; }
    function parseWireGuard(link) { return { type: 'wireguard', raw: link, name: getRemark(link) }; }


    // --- Generators (Config -> Share Link) ---
    const generators = {
        shadowsocks: generateShadowsocks,
        vmess: generateVMess,
        vless: generateVLESS,
        trojan: generateTrojan,
        hysteria2: generateHysteria2,
        tuic: generateTUIC
    };

    function generateShadowsocks(config) {
        const base64 = btoa(`${config.method}:${config.password}@${config.server}:${config.server_port}`);
        return `ss://${base64}#${encodeURIComponent(config.name || 'SS')}`;
    }

    function generateVMess(config) {
        const vmessConfig = {
            v: '2', ps: config.name || 'VMess',
            add: config.server, port: config.server_port,
            id: config.uuid, aid: config.alterId || 0,
            scy: config.cipher || 'auto', net: config.network || 'tcp',
            type: 'none', host: config.wsHost, path: config.wsPath,
            tls: config.tls ? 'tls' : ''
        };
        return `vmess://${btoa(JSON.stringify(vmessConfig))}`;
    }

    function generateVLESS(config) {
        const params = new URLSearchParams({
            encryption: config.encryption || 'none',
            type: config.network || 'tcp',
            security: config.tls ? 'tls' : 'none',
            ...(config.wsPath && { path: config.wsPath }),
            ...(config.wsHost && { host: config.wsHost }),
            ...(config.flow && { flow: config.flow }),
            ...(config.name && { remark: config.name })
        });
        for (const [key, value] of [...params.entries()]) {
            if (!value) params.delete(key);
        }
        return `vless://${config.uuid}@${config.server}:${config.server_port}?${params}#${encodeURIComponent(config.name || '')}`;
    }

    function generateTrojan(config) {
        const params = new URLSearchParams({
            sni: config.sni || '',
            ...(config.alpn && { alpn: config.alpn.join(',') }),
            ...(config.network && config.network !== 'tcp' && { type: config.network }),
            ...(config.security && config.security !== 'tls' && { security: config.security }),
            ...(config.wsPath && { path: config.wsPath }),
            ...(config.wsHost && { host: config.wsHost }),
            ...(config.flow && { flow: config.flow }),
            ...(config.fp && { fp: config.fp }),
            ...(config.pbk && { pbk: config.pbk }),
            ...(config.sid && { sid: config.sid }),
            ...(config.allowInsecure && { allowInsecure: '1' }),
            ...(config.name && { remark: config.name })
        });
        // Cleanup empty params
        for (const [key, value] of [...params.entries()]) {
            if (!value) params.delete(key);
        }
        return `trojan://${config.password}@${config.server}:${config.server_port}?${params}#${encodeURIComponent(config.name || '')}`;
    }

    function generateHysteria2(config) {
        const params = new URLSearchParams();
        if (config.tls?.insecure) params.set('insecure', '1');
        if (config.obfs?.type) params.set('obfs', config.obfs.type);
        if (config.obfs?.password) params.set('obfs-password', config.obfs.password);

        const query = params.toString() ? '/?' + params.toString() : '';
        return `hy2://${config.password}@${config.server}:${config.server_port}${query}#${encodeURIComponent(config.name || 'Hy2')}`;
    }

    function generateTUIC(config) {
        const params = new URLSearchParams();
        if (config.password) params.set('password', config.password);
        if (config.congestion) params.set('congestion-control', config.congestion);
        if (config.udp_relay) params.set('udp-relay-mode', 'native');

        return `tuic://${config.uuid}@${config.server}:${config.server_port}?${params}#${encodeURIComponent(config.name || 'TUIC')}`;
    }

    function validateConfig(config) {
        if (!config.type || !config.server || !config.server_port) {
            // throw new Error('Invalid config: missing type, server, or port');
        }
        return true;
    }

    // --- YAML/JSON Helpers ---

    function yamlToJson(yamlStr) {
        return jsyaml.load(yamlStr);
    }

    function jsonToYaml(jsonObj) {
        return jsyaml.dump(jsonObj, { indent: 2 });
    }


    // --- Singbox Structure Conversion ---
    // These functions map between the flat internal config object and the nested Singbox JSON structure.

    // Convert Flat Config -> Singbox Outbound
    function toSingboxOutbound(config) {
        const outbound = {
            type: config.type,
            tag: config.name || 'proxy',
            server: config.server,
            server_port: config.server_port,
            password: config.password,
            uuid: config.uuid,
            method: config.method, // Shadowsocks
            plugin: config.plugin,
            plugin_opts: config.plugin_opts
        };

        // Transport Layer
        if (config.network && config.network !== 'tcp') {
            outbound.transport = {
                type: config.network,
                path: config.wsPath,
                headers: config.wsHost ? { Host: config.wsHost } : undefined
            };
            // Handle specific transport params if needed (e.g. quic, grpc)
            if (config.network === 'grpc' && config.wsPath) {
                outbound.transport.service_name = config.wsPath;
                delete outbound.transport.path;
            }
        }

        // TLS Layer
        if (config.security === 'tls' || config.tls) {
            outbound.tls = {
                enabled: true,
                server_name: config.sni,
                alpn: config.alpn,
                insecure: config.allowInsecure
            };
            // uTLS Fingerprint
            if (config.fp) outbound.tls.utls = { enabled: true, fingerprint: config.fp };
            // Reality
            if (config.pbk || config.sid) {
                outbound.tls.reality = {
                    enabled: true,
                    public_key: config.pbk,
                    short_id: config.sid
                };
            }
        }

        // Flow (VLESS/XTLS)
        if (config.flow) outbound.flow = config.flow;

        return outbound;
    }

    // Convert Singbox Outbound -> Flat Config
    function fromSingboxOutbound(outbound) {
        const config = {
            type: outbound.type,
            name: outbound.tag,
            server: outbound.server,
            server_port: outbound.server_port,
            password: outbound.password,
            uuid: outbound.uuid,
            method: outbound.method,
            plugin: outbound.plugin,
            plugin_opts: outbound.plugin_opts,
            flow: outbound.flow
        };

        // Transport
        if (outbound.transport) {
            config.network = outbound.transport.type;
            config.wsPath = outbound.transport.path || outbound.transport.service_name;
            if (outbound.transport.headers?.Host) {
                config.wsHost = outbound.transport.headers.Host;
            }
        } else {
            config.network = 'tcp';
        }

        // TLS
        if (outbound.tls && outbound.tls.enabled) {
            config.security = 'tls';
            config.sni = outbound.tls.server_name;
            config.alpn = outbound.tls.alpn;
            config.allowInsecure = outbound.tls.insecure;

            if (outbound.tls.utls) config.fp = outbound.tls.utls.fingerprint;
            if (outbound.tls.reality) {
                config.pbk = outbound.tls.reality.public_key;
                config.sid = outbound.tls.reality.short_id;
                config.security = 'reality';
            }
        }

        return config;
    }

    let configObj;

    // --- Main Parsing Flow ---
    switch (inputType) {
        case 'manual':
        case 'sharelink':
            configObj = parseManual(input);
            break;
        case 'json':
            const parsedJson = JSON.parse(input);
            const sbOutbound = parsedJson.outbounds?.[0] || parsedJson;
            configObj = fromSingboxOutbound(sbOutbound);
            validateConfig(configObj);
            break;
        case 'yaml':
            const parsedYaml = yamlToJson(input);
            const sbOutboundYaml = parsedYaml.outbounds?.[0] || parsedYaml;
            configObj = fromSingboxOutbound(sbOutboundYaml);
            validateConfig(configObj);
            break;
    }

    // --- Main Generation Flow ---
    let result;
    switch (outputType) {
        case 'manual':
        case 'sharelink':
            const genFn = generators[configObj.type];
            if (!genFn) throw new Error(`Manual format not supported for ${configObj.type}`);
            result = genFn(configObj);
            break;
        case 'json':
            const sbConfig = toSingboxOutbound(configObj);
            result = createFullSingboxConfig(sbConfig);
            result = JSON.stringify(result, null, 2);
            break;
        case 'yaml':
            const sbConfigYaml = toSingboxOutbound(configObj);
            const jsonConfig = createFullSingboxConfig(sbConfigYaml);
            result = jsonToYaml(jsonConfig);
            break;
    }

    return result;
}

// Generate a full Singbox config template wrapping the outbound
function createFullSingboxConfig(outbound) {
    // Ensure tag is set from name
    if (outbound.name && !outbound.tag) {
        outbound.tag = outbound.name;
    } else if (!outbound.tag) {
        outbound.tag = "proxy";
    }

    return {
        dns: {
            servers: [
                { tag: "google", address: "8.8.8.8", detour: "direct" },
                { tag: "local", address: "local", detour: "direct" }
            ]
        },
        inbounds: [
            {
                type: "mixed",
                tag: "mixed-in",
                listen: "127.0.0.1",
                listen_port: 2080
            }
        ],
        log: { level: "info" },
        outbounds: [outbound, { tag: "direct", type: "direct" }, { tag: "bypass", type: "direct" }],
        route: {
            rules: [
                { protocol: "dns", outbound: "dns-out" },
                { geosite: "cn", outbound: "direct" },
                { geoip: "private", outbound: "direct" }
            ]
        }
    };
}

// @name DNS Jumper
// @version 0.2.0
// @description Route Discord Phoenix DNS lookups through DNS-over-HTTPS (RFC 8484) with TTL caching and automatic OS fallback.
// @author GxVitor
// @permissions native

const DLL_SHA256 = "bbcd1dece67430c4f9844e55ef04d641d8f378532937b3a9df5395df69c7b16f";
const DLL_URL = "https://github.com/GxVitor/dns-jumper/releases/download/v0.2.0/dns_jumper.dll";

let libId = null;

function callNative(name, arg) {
  if (libId === null) {
    phoenix.log.warn("native library is not loaded yet");
    return null;
  }
  try {
    const raw = phoenix.native.call(libId, name, arg ?? "");
    return raw ? JSON.parse(raw) : null;
  } catch (err) {
    phoenix.log.error("native call failed:", name, String(err));
    return null;
  }
}

function toast(msg) {
  if (phoenix.ui && typeof phoenix.ui.toast === "function") {
    try { phoenix.ui.toast(msg); } catch {}
  }
}

function applyConfig(overrides = {}) {
  const provider = overrides.provider ?? settings.provider;
  const enabled = overrides.enabled ?? settings.enabled;
  const customIp = overrides.customIp ?? settings.customIp;
  const customHost = overrides.customHost ?? settings.customHost;
  const customPath = overrides.customPath ?? settings.customPath;

  const payload = [
    "enabled=" + (enabled ? "1" : "0"),
    "provider=" + provider,
    "ipv4_only=1",
    "ip=" + String(customIp || "1.1.1.1").trim(),
    "host=" + String(customHost || "cloudflare-dns.com").trim(),
    "path=" + String(customPath || "/dns-query").trim(),
    "port=443",
    "min_ttl=30",
    "max_ttl=3600",
    "timeout_ms=1500",
  ].join("\n");

  const res = callNative("dns_configure", payload);
  phoenix.log.info("applied config:", res);
  return res;
}

const settings = phoenix.settings.define({
  info: {
    type: "notice",
    title: "DNS Jumper (DoH)",
    description: "Uses encrypted DNS-over-HTTPS for Discord lookups. Falls back to Windows DNS automatically if offline or timed out.",
  },
  enabled: {
    type: "switch",
    title: "Enable DNS Jumper",
    description: "Turn off anytime to return immediately to your system DNS.",
    default: true,
    onChange(v) { applyConfig({ enabled: v }); },
  },
  provider: {
    type: "select",
    title: "DNS Provider",
    description: "Switching clears cached DNS entries automatically.",
    default: "cloudflare",
    options: [
      { value: "cloudflare", label: "Cloudflare (Fast, privacy-focused)" },
      { value: "google", label: "Google (High availability)" },
      { value: "quad9", label: "Quad9 (Malware blocking)" },
      { value: "adguard", label: "AdGuard (Ad & tracker blocking)" },
      { value: "custom", label: "Custom DoH server" },
    ],
    onChange(v) { applyConfig({ provider: v }); },
  },
  customIp: {
    type: "text",
    title: "Custom Server IP",
    description: "Only used for Custom DoH. Enter a numeric IP (e.g. 1.1.1.1) to avoid DNS loops.",
    default: "1.1.1.1",
    onChange(v) { applyConfig({ customIp: v }); },
  },
  customHost: {
    type: "text",
    title: "Custom TLS Hostname",
    description: "Only used for Custom DoH (e.g. cloudflare-dns.com or dns.nextdns.io).",
    default: "cloudflare-dns.com",
    onChange(v) { applyConfig({ customHost: v }); },
  },
  customPath: {
    type: "text",
    title: "Custom Endpoint Path",
    description: "Only used for Custom DoH (e.g. /dns-query).",
    default: "/dns-query",
    onChange(v) { applyConfig({ customPath: v }); },
  },
  testNow: {
    type: "button",
    title: "Test Connection",
    description: "Runs a live DoH lookup for discord.com and shows latency.",
    onPress() {
      const res = callNative("dns_probe", "discord.com");
      phoenix.log.info("probe:", res);
      if (res && res.ok) {
        const ip = res.ips && res.ips.length ? res.ips[0] : "no IP";
        toast("DoH OK (" + res.provider + "): " + ip + " (" + res.rtt_ms + " ms)");
      } else {
        toast("DoH fallback: " + (res ? res.error : "no response"));
      }
    },
  },
  resetStats: {
    type: "button",
    title: "Clear DNS Cache",
    description: "Flushes cached records and resets counters.",
    onPress() {
      const res = callNative("dns_clear_cache");
      phoenix.log.info("cache cleared:", res);
      toast("DNS cache cleared");
    },
  },
});

async function init() {
  if (!phoenix.native) {
    phoenix.log.error("phoenix.native unavailable (check // @permissions native)");
    return;
  }
  try {
    libId = await phoenix.native.load(DLL_URL, DLL_SHA256);
    phoenix.log.info("loaded native library id =", libId);
    applyConfig();
  } catch (err) {
    phoenix.log.warn("failed to load native library:", String(err));
  }
}

phoenix.onUnload(() => {
  libId = null;
});

init();
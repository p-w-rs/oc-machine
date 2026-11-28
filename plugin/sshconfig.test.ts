import { before, test } from "node:test"
import assert from "node:assert/strict"
import { fileURLToPath } from "node:url"
import { ToolEnv } from "oc-secure-kit"
import { normalizeMachine, type Machine } from "./model.js"
import { configHeader, probeCommand, renderConfig, validateConfig, xauthWrapper, type SshPolicy } from "./sshconfig.js"

/** The plugin's own tools (shared with the other test files; installed once per tools version). */
const tools = new ToolEnv({ plugin: "oc-machine", manifestDir: fileURLToPath(new URL("../tools/", import.meta.url)), dir: fileURLToPath(new URL("../.local/test-tools/", import.meta.url)) })
before(async () => { await tools.ensure() })

const open: SshPolicy = { ssh: true, x11: true, agentForward: true }
const machines: Machine[] = [
  normalizeMachine({ id: "bastion", ssh: { host: "bastion.example.com", user: "ops", auth: "agent", identityAgent: "~/Library/Containers/x/agent.sock" } }),
  normalizeMachine({
    id: "gpu", label: "GPU box #1", ssh: {
      host: "10.1.2.3", user: "me", port: 2222, proxyJump: "bastion", auth: "key", identityFile: "~/.ssh/id ed25519",
      forwardX11: true, forwardX11Trusted: true, forwardAgent: true, localForwards: ["8888:localhost:8888", "127.0.0.1:6006:localhost:6006"],
      serverAliveInterval: 30, options: { Compression: "yes" },
    },
  }),
  normalizeMachine({ id: "legacy", ssh: { host: "old.example.com", auth: "password" } }),
  normalizeMachine({ id: "gen", ssh: { host: "gen.example.com", auth: "generated" } }),
  normalizeMachine({ id: "laptop" }),
]

test("renders a config that ssh -G accepts with the intended options", async () => {
  const text = renderConfig(machines, { keysDir: "/data/oc-machine/keys", policy: () => open })
  assert.doesNotMatch(text, /Host laptop/, "machines without ssh get no block")
  const resolved = await validateConfig(text, ["bastion", "gpu", "legacy", "gen"])
  const gpu = resolved.get("gpu")!
  assert.deepEqual(gpu.get("hostname"), ["10.1.2.3"])
  assert.deepEqual(gpu.get("user"), ["me"])
  assert.deepEqual(gpu.get("port"), ["2222"])
  assert.deepEqual(gpu.get("proxyjump"), ["bastion"])
  assert.deepEqual(gpu.get("forwardx11"), ["yes"])
  assert.deepEqual(gpu.get("forwardx11trusted"), ["yes"])
  assert.deepEqual(gpu.get("forwardagent"), ["yes"])
  assert.deepEqual(gpu.get("identitiesonly"), ["yes"])
  assert.ok(gpu.get("identityfile")!.some(path => path.endsWith("/.ssh/id ed25519")), "quoted path with a space survives")
  assert.deepEqual(gpu.get("localforward"), ["8888 [localhost]:8888", "[127.0.0.1]:6006 [localhost]:6006"])
  assert.deepEqual(gpu.get("serveraliveinterval"), ["30"])
  assert.deepEqual(gpu.get("compression"), ["yes"])
  assert.match(resolved.get("legacy")!.get("preferredauthentications")![0]!, /keyboard-interactive,password/)
  assert.deepEqual(resolved.get("legacy")!.get("pubkeyauthentication"), ["false"])
  assert.ok(resolved.get("gen")!.get("identityfile")!.includes("/data/oc-machine/keys/gen"))
  assert.ok(resolved.get("bastion")!.get("identityagent")![0]!.endsWith("/Library/Containers/x/agent.sock"))
})

test("the any-agent row removes hosts and forwarding from the shell's config", async () => {
  const policy = (id: string): SshPolicy => id === "legacy" ? { ...open, ssh: false } : { ssh: true, x11: false, agentForward: false }
  const text = renderConfig(machines, { keysDir: "/k", policy })
  assert.doesNotMatch(text, /Host legacy/)
  const gpu = (await validateConfig(text, ["gpu"])).get("gpu")!
  assert.deepEqual(gpu.get("forwardx11"), ["no"])
  assert.deepEqual(gpu.get("forwardagent"), ["no"])
  assert.equal(gpu.get("forwardx11trusted")?.[0], "no", "trusted is not emitted, so ssh's default (no) applies")
})

test("a machine that jumps through a denied host is skipped, others still render", async () => {
  const policy = (id: string): SshPolicy => id === "bastion" ? { ...open, ssh: false } : open
  const text = renderConfig(machines, { keysDir: "/k", policy })
  assert.match(text, /# gpu skipped: gpu jumps through bastion, which has no ssh access/)
  assert.match(text, /Host legacy/)
  await validateConfig(text, ["legacy"])
})

test("validateConfig reports ssh's own error", async () => {
  await assert.rejects(validateConfig("Host x\n  NoSuchOption yes\n", ["x"]), /ssh rejected the generated config for x/)
})

test("routes: preferred addresses tried first with a 1 s probe, optional network gate, one host key; reachability hint", async () => {
  const { renderConfig, validateConfig, unreachableHint } = await import("./sshconfig.js")
  const { normalizeMachine } = await import("./model.js")
  const lab = normalizeMachine({ id: "lab", ssh: { host: "ssh.example.org", port: 49222, user: "me", auth: "agent", routes: [{ host: "192.0.2.80", network: "192.0.2.0/24" }] } })
  const work = normalizeMachine({ id: "gpu-2", ssh: { host: "10.10.245.250", auth: "agent", reachability: "office Wi-Fi or work VPN" } })
  const text = renderConfig([lab, work], { keysDir: "/k", policy: () => ({ ssh: true, x11: false, agentForward: false }) })
  assert.match(text, /Match originalhost lab localnetwork 192\.0\.2\.0\/24 exec "if command -v nc[^"]*192\.0\.2\.80 22[^"]*"\n  HostName 192\.0\.2\.80\n  Port 22\nHost lab\n/)
  assert.match(text, /HostKeyAlias lab/)
  assert.match(text, /ConnectTimeout 10/)
  assert.match(text, /# gpu-2 \(reachable from: office Wi-Fi or work VPN\)/)
  const resolved = await validateConfig(text, ["lab", "gpu-2"])
  // The probe to 192.0.2.80 (TEST-NET-1, never routed) fails here (or we're not on that network), so the public route resolves.
  assert.equal(resolved.get("lab")!.get("hostname")![0], "ssh.example.org")
  assert.equal(resolved.get("lab")!.get("port")![0], "49222")
  assert.equal(resolved.get("lab")!.get("hostkeyalias")![0], "lab")
  assert.match(unreachableHint("ssh: connect to host 10.10.245.250 port 22: Operation timed out", work)!, /only reachable from: office Wi-Fi or work VPN/)
  assert.equal(unreachableHint("Permission denied (publickey)", work), undefined)
  assert.throws(() => normalizeMachine({ id: "x", ssh: { host: "h", routes: [{ host: "a", network: "home" }] } }), /CIDR/)
  // A route that answers wins: a local listener on 127.0.0.1.
  const net = await import("node:net")
  const server = net.createServer().listen(0, "127.0.0.1")
  await new Promise(resolve => server.once("listening", resolve))
  const port = (server.address() as { port: number }).port
  const near = normalizeMachine({ id: "near", ssh: { host: "far.example.org", auth: "agent", routes: [{ host: "127.0.0.1", port }] } })
  const live = await validateConfig(renderConfig([near], { keysDir: "/k", policy: () => ({ ssh: true, x11: false, agentForward: false }) }), ["near"])
  server.close()
  assert.equal(live.get("near")!.get("hostname")![0], "127.0.0.1")
  assert.equal(live.get("near")!.get("port")![0], String(port))
})

test("X11: the X server's own xauth through a wrapper; a macOS launchd display is looked up as unix:N", async () => {
  const { mkdtemp, writeFile, chmod, rm } = await import("node:fs/promises")
  const { tmpdir } = await import("node:os")
  const { join } = await import("node:path")
  const { execFileSync } = await import("node:child_process")
  const dir = await mkdtemp(join(tmpdir(), "oc-machine-xauth-"))
  try {
    // A fake xauth that prints its arguments; the first candidate is missing, the second is used.
    const fake = join(dir, "xauth")
    await writeFile(fake, '#!/bin/sh\necho "xauth:$*"\n')
    await chmod(fake, 0o755)
    const wrapper = join(dir, "wrapper")
    await writeFile(wrapper, xauthWrapper([join(dir, "missing"), fake]))
    await chmod(wrapper, 0o700)
    const run = (...args: string[]) => execFileSync(wrapper, args, { encoding: "utf8", env: { PATH: "/usr/bin:/bin" } }).trim()
    assert.equal(run("list", "/private/tmp/com.apple.launchd.abc/org.xquartz:0"), "xauth:list unix:0")
    assert.equal(run("list", "/private/tmp/com.apple.launchd.abc/org.xquartz:1"), "xauth:list unix:1")
    // Everything else passes through unchanged: other displays, and the untrusted generate/list with a file.
    assert.equal(run("list", ":0"), "xauth:list :0")
    assert.equal(run("list", "localhost:10.0"), "xauth:list localhost:10.0")
    assert.equal(run("-f", "/t/xauthfile", "list", "/private/tmp/x/org.xquartz:0"), "xauth:-f /t/xauthfile list /private/tmp/x/org.xquartz:0")
    assert.equal(run("-f", "/t/f", "generate", "/private/tmp/x/org.xquartz:0", "MIT-MAGIC-COOKIE-1", "untrusted"), "xauth:-f /t/f generate /private/tmp/x/org.xquartz:0 MIT-MAGIC-COOKIE-1 untrusted")
  } finally { await rm(dir, { recursive: true, force: true }) }
  // The config names it only for machines with X11 forwarding allowed, and never over the user's own XAuthLocation.
  const x11 = normalizeMachine({ id: "x", ssh: { host: "x.example.org", auth: "agent", forwardX11: true } })
  const own = normalizeMachine({ id: "own", ssh: { host: "o.example.org", auth: "agent", forwardX11: true, options: { XAuthLocation: "/my/xauth" } } })
  const text = renderConfig([x11, own, machines[2]!], { keysDir: "/k", policy: () => open, xauth: "/run/xauth" })
  assert.match(text, /Host x\n(?:  .*\n)*  XAuthLocation \/run\/xauth\n/)
  assert.doesNotMatch(text, /XAuthLocation \/run\/xauth[\s\S]*XAuthLocation \/run\/xauth/, "only once, for x")
  assert.match(text, /XAuthLocation \/my\/xauth/)
  assert.doesNotMatch(renderConfig([x11], { keysDir: "/k", policy: () => ({ ...open, x11: false }), xauth: "/run/xauth" }), /XAuthLocation/)
  const resolved = await validateConfig(text, ["x"], (await tools.bin("ssh"))!)
  assert.deepEqual(resolved.get("x")!.get("xauthlocation"), ["/run/xauth"])
})

test("the route probe uses the plugin's own socat: IPv6 in brackets, % doubled for ssh, an odd path falls back to nc", () => {
  assert.equal(probeCommand("192.0.2.1", 22, "/t/bin/socat"), "'/t/bin/socat' -u OPEN:/dev/null TCP:192.0.2.1:22,connect-timeout=1 >/dev/null 2>&1")
  assert.match(probeCommand("fe80::1%en0", 2222, "/t/bin/socat"), /TCP:\[fe80::1%%en0\]:2222,connect-timeout=1 /)
  assert.match(probeCommand("[2001:db8::1]", 22, "/t/bin/socat"), /TCP:\[2001:db8::1\]:22,/)
  assert.match(probeCommand("192.0.2.1", 22, "/odd'dir/socat"), /^if command -v nc/)
  assert.match(probeCommand("192.0.2.1", 22), /^if command -v nc/)
})

test("with the plugin's own ssh and socat: a route that answers wins, a closed one falls back; UseKeychain is ignored", async () => {
  const [ssh, socat] = [await tools.bin("ssh"), await tools.bin("socat")]
  assert.ok(ssh && socat)
  const net = await import("node:net")
  const server = net.createServer().listen(0, "127.0.0.1")
  await new Promise(resolve => server.once("listening", resolve))
  const port = (server.address() as { port: number }).port
  const machines = [
    normalizeMachine({ id: "near", ssh: { host: "far.example.org", auth: "agent", routes: [{ host: "127.0.0.1", port }], options: { UseKeychain: "yes", AddKeysToAgent: "yes" } } }),
    normalizeMachine({ id: "closed", ssh: { host: "far.example.org", auth: "agent", routes: [{ host: "127.0.0.1", port: 1 }] } }),
  ]
  const text = renderConfig(machines, { keysDir: "/k", policy: () => open, socat })
  assert.match(text, /^IgnoreUnknown UseKeychain$/m)
  const resolved = await validateConfig(text, ["near", "closed"], ssh)
  server.close()
  assert.equal(resolved.get("near")!.get("hostname")![0], "127.0.0.1")
  assert.equal(resolved.get("near")!.get("port")![0], String(port))
  assert.equal(resolved.get("closed")!.get("hostname")![0], "far.example.org")
  // Without the header the same ssh rejects the Apple-only option.
  await assert.rejects(validateConfig(text.replace(/^IgnoreUnknown .*$/m, ""), ["near"], ssh), /UseKeychain|Bad configuration option/)
  // A machine's own IgnoreUnknown patterns join the header.
  assert.equal(configHeader([normalizeMachine({ id: "m", ssh: { host: "h", options: { IgnoreUnknown: "GSSAPIKexAlgorithms, Foo" } } })]), "IgnoreUnknown UseKeychain,GSSAPIKexAlgorithms,Foo")
})

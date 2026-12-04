// oc-machine in the OpenCode TUI: /machines opens what Settings > Machines shows in OpenCode
// Desktop: secrets (sudo and ssh passwords, key passphrases, env var values) typed into a masked
// field, "this computer", permissions, what agents are waiting for, export and import.
import { define, submenu, type Admin, type Item } from "./tui-admin.js"
import { inherited, MachinesRpc, type StateView } from "./rpc.js"

const LABELS: Record<string, string> = {
  ssh: "ssh", sudo: "sudo", x11: "X11", "agent-forward": "agent forwarding", manage: "edit", remove: "remove", use: "use",
}
const slotLabel = (slot: string) => ({ value: "value", sudo: "sudo password", "ssh-password": "ssh password", "key-passphrase": "key passphrase", "ssh-key": "generated key" })[slot] ?? slot

function secretItems(entity: string, slots: Record<string, string>, typable: (slot: string) => boolean): Item[] {
  const items: Item[] = []
  for (const [slot, status] of Object.entries(slots)) {
    if (!typable(slot)) {
      items.push({ title: `${slotLabel(slot)}: ${status}`, description: "made by the plugin (machine_ssh_keygen)", disabled: true, run: () => undefined })
      continue
    }
    items.push({
      title: `${status === "set" ? "Replace" : "Enter"} the ${slotLabel(slot)}`, description: status,
      run: async (a: Admin) => {
        const value = await a.secret(`${slotLabel(slot)} for ${entity}`)
        if (value) await a.try("setSecret", { entity, name: slot, value }, `Saved the ${slotLabel(slot)}`)
      },
    })
    if (status === "set") {
      items.push({ title: `Clear the ${slotLabel(slot)}`, run: async (a: Admin) => { if (await a.confirm("Clear", `Forget the ${slotLabel(slot)} of ${entity}?`, "Clear")) await a.try("unsetSecret", { entity, name: slot }, "Cleared") } })
    }
  }
  return items
}

export default define<StateView>({
  id: "oc-machine.tui",
  title: "Machines",
  slash: "machines",
  description: "ssh machines, sudo and env vars for agents: secrets and permissions",
  rpc: MachinesRpc,
  bundle: true,
  requests: state => state.requests.map(request => ({
    id: request.id,
    title: `Agent asks for: ${request.label}`,
    ...(request.purpose && { description: request.purpose }),
    run: async (a: Admin) => {
      const value = await a.secret(request.label, request.purpose || undefined)
      if (value) await a.try("setSecret", { entity: request.entity, name: request.name, value }, `Saved ${request.label}`)
      else if (await a.confirm("Dismiss", `Dismiss the agent's request for ${request.label}?`, "Dismiss")) await a.try("dismissRequest", { id: request.id })
    },
  })),
  menu: state => [
    ...state.machines.map(machine => submenu(
      machine.label ? `${machine.id} · ${machine.label}` : machine.id,
      [machine.ssh ?? (machine.local ? "this computer" : "local"), ...Object.entries(machine.secrets).map(([slot, status]) => `${slotLabel(slot)} ${status}`)].join(" · "),
      "Machines",
      () => [
        ...secretItems(machine.id, machine.secrets, slot => slot !== "ssh-key"),
        machine.local
          ? { title: "Not this computer", description: "it is marked as the computer OpenCode runs on", run: (a: Admin) => a.try("setLocal", { id: null }, "No machine is this computer") }
          : { title: "This is the computer OpenCode runs on", run: (a: Admin) => a.try("setLocal", { id: machine.id }, `${machine.id} is this computer`) },
        { title: "Permissions…", description: "what agents may do on it", run: (a: Admin) => a.permissions({ entity: machine.id, title: machine.id, groups: { Machine: state.machineCapabilities }, labels: LABELS }, inherited) },
      ],
    )),
    ...state.env.map(variable => submenu(
      variable.name,
      [variable.description, variable.secret ? `secret, ${variable.status}` : "not secret"].filter(Boolean).join(" · "),
      "Env vars",
      () => [
        ...(variable.secret ? secretItems(`env:${variable.name}`, { value: variable.status }, () => true) : []),
        { title: "Permissions…", description: "which agents may use it", run: (a: Admin) => a.permissions({ entity: `env:${variable.name}`, title: variable.name, groups: { "Env var": state.envCapabilities }, labels: LABELS }, inherited) },
      ],
    )),
    ...(state.machines.length || state.env.length ? [] : [{ title: "No machines or env vars yet", description: "ask an agent: \"add my server as a machine\"", disabled: true, run: () => undefined }]),
  ],
})

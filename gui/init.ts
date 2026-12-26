// oc-machine in OpenCode Desktop: the Machines tab of Settings › Accounts (the page itself is shared; see accounts.ts).
import plugin from "@opencode/plugin"
import { setupAccounts } from "./accounts"

export default plugin.defineWindow(ctx => {
  setupAccounts(ctx, { service: "machine", rpcId: "oc-machine.admin", title: "Machines", icon: "monitor" })
})

// Keeps your keys out of what OpenCode sends to a model. Made by sealedkeys, for this computer only.
// To stop it: sealedkeys setup opencode --remove (and --everywhere, if this file is in your home folder)
import { spawn } from "node:child_process"
import { createHash } from "node:crypto"

const command = [] // sealedkeys hook
const note =
  "Text like [hidden:NAME] stands for a secret that sealedkeys keeps from you. Don't try to get the value. You can use the placeholder when you edit the file it came from."

// Gives one event to sealedkeys. If that fails, so does what OpenCode was about to do.
function ask(event) {
  return new Promise((resolve, reject) => {
    const child = spawn(command[0], command.slice(1), { stdio: ["pipe", "pipe", "ignore"], windowsHide: true })
    const failed = () => reject(new Error("sealedkeys could not check this, so it was stopped. Install sealedkeys again with pip, or go on without it: sealedkeys setup opencode --remove"))
    const timer = setTimeout(() => child.kill(), 100_000)
    const out = []
    child.on("error", failed)
    child.on("close", (code) => {
      clearTimeout(timer)
      try {
        if (code !== 0) throw code
        resolve(JSON.parse(Buffer.concat(out).toString() || "{}"))
      } catch {
        failed()
      }
    })
    child.stdout.on("data", (part) => out.push(part))
    child.stdin.on("error", () => {})
    child.stdin.end(JSON.stringify(event))
  })
}

function sealedkeys(cwd, say) {
  const seen = new Map() // A chat is sent again with every request, so each piece of it is only checked once.
  const files = new Set() // .env files in other folders that the agent has named
  const told = new Set()
  const notes = new Map() // what to add to the result of a tool call

  async function clean(pieces) {
    const texts = pieces.map((piece) => JSON.stringify(piece) ?? "null")
    const keys = texts.map((text) => createHash("sha256").update(text).digest("base64"))
    const after = keys.map((key) => seen.get(key)) // null: nothing to hide in it
    const fresh = after.flatMap((text, i) => (text === undefined ? [i] : []))
    if (fresh.length) {
      const answer = await ask({ hook_event_name: "Request", cwd, files: [...files], pieces: fresh.map((i) => JSON.parse(texts[i])) })
      const more = answer.files.filter((file) => !files.has(file))
      if (more.length || seen.size > 50_000) seen.clear()
      if (more.length) {
        more.forEach((file) => files.add(file))
        return clean(pieces) // It knows more secrets now, and they can be in all of them.
      }
      if (answer.pieces.length !== fresh.length) throw new Error("sealedkeys gave a wrong answer")
      fresh.forEach((i, n) => {
        const text = JSON.stringify(answer.pieces[n])
        after[i] = text === texts[i] ? null : text
        seen.set(keys[i], after[i])
      })
      const news = answer.hidden.filter((name) => !told.has(name))
      news.forEach((name) => told.add(name))
      if (news.length) say(`hid ${news.join(", ")} from the model`)
    }
    return pieces.map((piece, i) => (after[i] === null ? piece : JSON.parse(after[i])))
  }

  // Refuses a command that would send a key to an unknown website, and puts a key back into the file it came from.
  async function before(tool, input, id) {
    if (!/^(?:bash|shell|write|edit|patch|apply_patch)$/.test(tool)) return input
    if (!/^(?:bash|shell)$/.test(tool) && !JSON.stringify(input ?? {}).includes("[hidden:")) return input
    const answer = (await ask({ hook_event_name: "PreToolUse", cwd, files: [...files], tool_name: tool, tool_input: input })).hookSpecificOutput ?? {}
    if (answer.permissionDecision === "deny") throw new Error(answer.permissionDecisionReason)
    if (answer.additionalContext) notes.set(id, `\n\n(${answer.additionalContext})`)
    return answer.updatedInput ?? input
  }

  function noted(id) {
    const text = notes.get(id) ?? ""
    notes.delete(id)
    return text
  }

  // A request to a model: its messages one by one, and the rest of it.
  async function body(text) {
    let data
    try {
      data = JSON.parse(text)
    } catch {}
    if (data?.constructor !== Object) return (await clean([text]))[0]
    const lists = Object.keys(data).filter((key) => Array.isArray(data[key]))
    const rest = Object.fromEntries(Object.entries(data).filter(([key]) => !lists.includes(key)))
    const pieces = await clean([rest, ...lists.flatMap((key) => data[key])])
    const after = { ...data, ...pieces.shift() }
    for (const key of lists) after[key] = pieces.splice(0, data[key].length)
    return JSON.stringify(after) === JSON.stringify(data) ? text : JSON.stringify(after)
  }

  return { clean, before, noted, body }
}

export default {
  id: "sealedkeys",

  // OpenCode 2
  async setup(ctx) {
    if (!ctx.session) return // Version 1 calls this too.
    const { clean, before, noted, body } = sealedkeys(ctx.location?.directory ?? process.cwd(), () => {})
    await ctx.session.hook("context", (event) => void event.system.push({ type: "text", text: note }))
    await ctx.session.hook("http.request", async (event) => {
      if (!event.request.body) return
      const text = await event.request.clone().text()
      const after = await body(text)
      if (after !== text) event.request = new Request(event.request, { body: after })
    })
    await ctx.tool.hook("execute.before", async (event) => {
      event.input = await before(event.tool, event.input, event.id)
    })
    await ctx.tool.hook("execute.after", async (event) => {
      if (!event.result) return
      const [result] = await clean([event.result])
      const text = noted(event.id)
      event.result = text ? { ...result, content: [...(result.content ?? []), { type: "text", text }] } : result
    })
  },

  // OpenCode 1
  async server({ client, directory }) {
    const say = (message) => client.tui.showToast({ body: { title: "sealedkeys", message, variant: "info", duration: 8_000 } }).catch(() => {})
    const { clean, before, noted } = sealedkeys(directory, say)
    const change = async (list) => void list.splice(0, list.length, ...(await clean(list)))
    return {
      "chat.message": async (_, { parts }) => change(parts), // also becomes the title
      "experimental.chat.messages.transform": async (_, { messages }) => {
        const parts = await clean(messages.flatMap((message) => message.parts))
        messages.splice(0, messages.length, ...messages.map((message) => ({ ...message, parts: parts.splice(0, message.parts.length) })))
      },
      "experimental.chat.system.transform": async (_, { system }) => {
        await change(system)
        system.push(note)
      },
      "tool.execute.before": async ({ tool, callID }, { args }) => {
        Object.assign(args, await before(tool, args, callID))
      },
      "tool.execute.after": async ({ callID }, output) => {
        const { title, output: text, metadata, content } = output // An MCP server gives content.
        Object.assign(output, (await clean([{ title, output: text, metadata, content }]))[0])
        const more = noted(callID)
        if (more && typeof output.output === "string") output.output += more
      },
    }
  },
}

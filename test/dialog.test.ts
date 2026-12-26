import { expect, test } from "bun:test"
import { Prompt } from "../src/prompt.js"
import macDialog from "../src/unlock.jxa" with { type: "text" }

// Build the real AppKit alert offscreen. Simulate numeric modal responses because
// the JXA bridge can expose the corresponding NSInteger constants as strings.
test.skipIf(process.platform !== "darwin")("macOS approval buttons match their responses", () => {
  const script = macDialog.replace("shown.alert.runModal", "RESPONSE").replace(
    "app.activateIgnoringOtherApps(true)",
    `
    var buttons = shown.alert.buttons
    if (Number(buttons.count) !== 3 || !shown.alert.accessoryView.isNil()) throw Error("Unexpected form")
    var labels = ["Deny", "Allow once", "Allow for session"]
    for (var i = 0; i < labels.length; i++) {
      if (ObjC.unwrap(buttons.objectAtIndex(i).title) !== labels[i]) throw Error("Unexpected button")
    }
    `,
  )
  expect(script).not.toContain("runModal")
  expect(script).toContain("Unexpected form")
  for (const [response, expected] of [
    ["1000", "denied"],
    ["1001", "once"],
    ["1002", "session"],
    ["-1", "denied"],
  ] as const) {
    const { stdout, exitCode } = Bun.spawnSync([
      "/usr/bin/osascript",
      "-l",
      "JavaScript",
      "-e",
      script.replace("RESPONSE", response),
      "Approval",
      "Example folder",
      "approve",
    ])
    expect(Prompt.parseApproval(stdout.toString(), exitCode)).toBe(expected)
  }
})

test.skipIf(process.platform !== "darwin")("only Allow lets dialogs move to another computer", () => {
  const script = macDialog.replace("app.activateIgnoringOtherApps(true)", "").replace(
    "shown.alert.runModal",
    `(function () {
      var buttons = shown.alert.buttons
      var labels = [0, 1].map(function (i) { return ObjC.unwrap(buttons.objectAtIndex(i).title) })
      if (Number(buttons.count) !== 2 || labels.join() !== "Cancel,Allow") throw Error("Unexpected buttons")
      return RESPONSE
    })()`,
  )
  expect(script).not.toContain("runModal")
  for (const [response, expected] of [
    ["1000", "denied"],
    ["1001", "yes"],
    ["-1", "denied"],
  ] as const) {
    const { stdout, exitCode } = Bun.spawnSync([
      "/usr/bin/osascript",
      "-l",
      "JavaScript",
      "-e",
      script.replace("RESPONSE", response),
      "Question",
      "Detail",
      "choose",
    ])
    expect(Prompt.parseConsent(stdout.toString(), exitCode)).toBe(expected)
  }
})

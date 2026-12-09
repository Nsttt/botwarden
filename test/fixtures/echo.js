// A portable `echo` for tests: prints its arguments, space-separated, then a newline.
process.stdout.write(`${process.argv.slice(2).join(" ")}\n`)

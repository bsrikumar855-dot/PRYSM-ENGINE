#!/usr/bin/env node
// Entry point for the `prysm` command (installed: dist/cli/bin.js; from a clone: `node src/cli/bin.ts <command> ...`).
// node:sqlite prints an ExperimentalWarning on import; drop the default warning printer before it is loaded so
// stderr carries only PRYSM messages. Exit code is set via exitCode so piped stdout is never truncated.
// A closed pipe (`| head`) ends quietly with exit code 0.
process.removeAllListeners('warning');

if (process.argv[2] === 'proxy') {
  // The proxy is a process entry point of its own (signals, stream errors, exit codes). Drop the subcommand word
  // so it sees the same argv as `node src/proxy/bin.ts`, and install none of the CLI stream handlers below.
  process.argv.splice(2, 1);
  await import('../proxy/bin.ts');
} else {
  let closed = false;
  process.stdout.on('error', () => { closed = true; });
  process.stderr.on('error', () => { /* ignore */ });

  const { run } = await import('./main.ts');
  const code = await run(process.argv.slice(2), {
    out: (line) => { if (!closed) process.stdout.write(line + String.fromCharCode(10)); },
    err: (line) => { process.stderr.write(line + String.fromCharCode(10)); },
  });
  process.exitCode = closed ? 0 : code;
}

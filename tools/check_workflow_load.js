#!/usr/bin/env node
'use strict';

// Fails on the workflow files GitHub would refuse to load, read with
// actionlint's own parser: the `actionlint` npm package is the Go tool built
// to WebAssembly, so this needs nothing beyond `npm ci` in
// tools/workflow-lint and no network after it.
//
// The build workflows run only on master, so nothing reads them before a
// merge, and a file that does not load produces no job, no log and only "This
// run likely failed because of a workflow file issue": master runs
// 47612910819, 47612910007 and 47612909178 at 80f5367, after the first repair
// of audit f4bf01d E1. tools/check_repo_hygiene.py reads the same files with
// its own rules and missed that one - an empty expression in a shell comment,
// which the loader reads like any other - so this is the independent second
// opinion, and it names the exact spot ("unexpected end of input while
// parsing variable access ... expecting IDENT").
//
// Every finding fails the lane except `runner-label`: this build of the tool
// predates the `ubuntu-24.04` image and reports it unknown, on files that load.
// An `expression` finding is the loader's own grammar - an empty,
// unterminated or unknown named-value expression keeps the whole file from
// loading; an unknown property or a wrong arity is a job that fails when it
// runs. A finding of a kind not seen before fails too, until it is read.
//
// Usage: node tools/check_workflow_load.js [repository-root]

const { readdirSync, readFileSync } = require('node:fs');
const { join } = require('node:path');

const here = __dirname;
const root = process.argv[2] ? join(process.argv[2]) : join(here, '..');
const BENIGN = new Set(['runner-label']);

async function main() {
  const linterPath = require.resolve('actionlint', { paths: [join(here, 'workflow-lint')] });
  const { createLinter } = require(linterPath);
  const directory = join(root, '.github', 'workflows');
  const files = readdirSync(directory).filter((name) => name.endsWith('.yml')).sort();
  if (files.length === 0) {
    console.log(`no workflow files under ${directory}`);
    process.exit(1);
  }
  let failures = 0;
  for (const name of files) {
    const path = join(directory, name);
    let results;
    try {
      const lint = await createLinter();
      results = lint(readFileSync(path, 'utf8'), path);
    } catch (error) {
      failures += 1;
      console.log(`${name}: actionlint could not read the file (${error && error.message}); `
                  + 'it crashed on the empty expression at 80f5367 too, so GitHub may refuse it');
      continue;
    }
    for (const finding of results) {
      const fatal = !BENIGN.has(finding.kind);
      if (fatal) failures += 1;
      const message = fatal ? finding.message : finding.message.split('. ')[0];
      console.log(`${fatal ? 'FAIL' : 'note'} ${name}:${finding.line}:${finding.column} `
                  + `[${finding.kind}] ${message}`);
    }
  }
  if (failures > 0) {
    console.log(`${failures} actionlint finding(s) in ${files.length} workflow file(s); the lane fails`);
    process.exit(1);
  }
  console.log(`actionlint read ${files.length} workflow file(s); none has a finding that keeps it from loading`);
  process.exit(0);
}

main().catch((error) => {
  console.error(`actionlint lane did not run: ${error && error.stack ? error.stack : error}`);
  console.error('expected `npm ci --prefix tools/workflow-lint` to have installed the tool first');
  process.exit(2);
});

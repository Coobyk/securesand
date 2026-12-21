import { test } from 'node:test';
import assert from 'node:assert/strict';
import { resolveInput, InputError } from '../src/input.ts';

test('resolves a GitHub repo URL', () => {
  const r = resolveInput('https://github.com/owner/repo');
  assert.equal(r.kind, 'repo');
  assert.equal(r.fetch.mode, 'git');
  assert.equal(r.fetch.url, 'https://github.com/owner/repo.git');
});

test('resolves a GitHub repo URL with .git suffix and trailing slash', () => {
  const r = resolveInput('https://github.com/owner/repo.git/');
  assert.equal(r.kind, 'repo');
  assert.equal(r.fetch.url, 'https://github.com/owner/repo.git');
});

test('resolves a GitHub tree URL with branch', () => {
  const r = resolveInput('https://github.com/owner/repo/tree/dev');
  assert.equal(r.kind, 'repo');
  assert.equal(r.fetch.mode, 'git');
  assert.equal(r.fetch.branch, 'dev');
  assert.equal(r.fetch.url, 'https://github.com/owner/repo.git');
});

test('resolves a GitHub blob URL to raw file', () => {
  const r = resolveInput('https://github.com/owner/repo/blob/main/scripts/install.sh');
  assert.equal(r.kind, 'url');
  assert.equal(r.fetch.mode, 'http');
  assert.equal(r.fetch.url, 'https://raw.githubusercontent.com/owner/repo/main/scripts/install.sh');
});

test('resolves git@ SSH URL', () => {
  const r = resolveInput('git@github.com:owner/repo.git');
  assert.equal(r.kind, 'repo');
  assert.equal(r.fetch.url, 'https://github.com/owner/repo.git');
});

test('resolves generic URL as http fetch', () => {
  const r = resolveInput('https://example.com/install.sh');
  assert.equal(r.kind, 'url');
  assert.equal(r.fetch.mode, 'http');
  assert.equal(r.fetch.url, 'https://example.com/install.sh');
});

test('resolves curl | sh command as a one-line command', () => {
  const r = resolveInput('curl -fsSL https://example.com/install.sh | sh');
  assert.equal(r.kind, 'command');
  assert.equal(r.fetch.mode, 'command');
  assert.equal(r.fetch.content, 'curl -fsSL https://example.com/install.sh | sh');
});

test('resolves pasted multi-line script', () => {
  const script = '#!/usr/bin/env bash\necho hi\nls -la ~\n';
  const r = resolveInput(script);
  assert.equal(r.kind, 'script');
  assert.equal(r.fetch.mode, 'paste');
  assert.equal(r.fetch.content, script);
  assert.equal(r.fetch.path, 'script.sh');
});

test('adds trailing newline to pasted scripts', () => {
  const r = resolveInput('#!/bin/sh\necho hi');
  assert.equal(r.fetch.content, '#!/bin/sh\necho hi\n');
});

test('rejects empty input', () => {
  assert.throws(() => resolveInput('   '), InputError);
});

test('rejects NUL bytes and oversized input', () => {
  assert.throws(() => resolveInput('echo hi\0rm -rf /'), InputError);
  assert.throws(() => resolveInput('a'.repeat(200_001)), InputError);
});

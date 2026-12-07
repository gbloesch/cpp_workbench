'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const root = path.resolve(__dirname, '..');
const executable = name => path.join(root, 'bin', `${process.platform}-${process.arch}`, name + (process.platform === 'win32' ? '.exe' : ''));
function native(name, request) {
  const r = spawnSync(executable(name), [], { input: JSON.stringify(request), encoding: 'utf8', timeout: 5000 });
  if (r.error) throw r.error;
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout);
}
function analyze(source, memoryEnabled = true) {
  return native('security_analyzer', { source, rules: { schemaVersion: 1, sqlEnabled: false, integerEnabled: false, memoryEnabled } });
}
const allocations = [['new int(5)', 'delete p'], ['new int[10]', 'delete[] p'], ['(int*)malloc(40)', 'free(p)'], ['(int*)calloc(10, 4)', 'free(p)']];
for (const [allocation, cleanup] of allocations) {
  test(`valid cleanup: ${allocation}`, () => assert.deepEqual(analyze(`void f(){ int* p=${allocation}; ${cleanup}; }`).findings, []));
  test(`leak: ${allocation}`, () => assert.deepEqual(analyze(`void f(){ int* p=${allocation}; }`).findings.map(f => f.type), ['memory-leak']));
}
for (const [allocation, cleanup] of [['new int(5)','free(p)'], ['(int*)malloc(40)','delete p'], ['new int[10]','delete p'], ['new int(5)','delete[] p'], ['(int*)calloc(10,4)','delete p']]) {
  test(`mismatch: ${allocation} / ${cleanup}`, () => {
    const source = `void f(){ int* p=${allocation}; ${cleanup}; }`;
    const findings = analyze(source).findings;
    assert.equal(findings.length, 1);
    assert.equal(findings[0].type, 'memory-mismatch');
    assert.equal(findings[0].ruleId, 'memory.mismatched-deallocation');
    assert.equal(findings[0].cwe, 'CWE-762');
  });
}
test('memory analysis can be disabled', () => assert.deepEqual(analyze('void f(){ int* p=new int(5); free(p); int* q=new int(2); }', false).findings, []));
test('mismatch through pointer alias', () => assert.equal(analyze('void f(){ int* p=new int(5); auto q=p; free(q); }').findings[0].type, 'memory-mismatch'));
test('mismatch report counts and pipeline validation', () => {
  const source = 'void f(){ int* p=new int[5]; delete p; }';
  const analysis = analyze(source);
  require('../src/pipeline').validateFindings(analysis.findings, Buffer.byteLength(source));
  const report = native('pattern_analyzer', { source, analysis });
  assert.equal(report.memoryMismatchCount, 1);
  assert.equal(report.memoryLeakCount, 0);
  const all = require('../src/reports').aggregate([{ ...report, filePath: 'sample.cpp' }]);
  assert.equal(all.totals.memoryMismatches, 1);
  assert.equal(all.rows.filter(r => r.type === 'memory-mismatch').reduce((n,r) => n+r.count,0), 1);
});

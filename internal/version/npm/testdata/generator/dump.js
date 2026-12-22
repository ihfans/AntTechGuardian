// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict'
// usage: node dump.js <node-semver-root> <out-fixtures.json> <out-differential.json>
const path = require('path')
const fs = require('fs')
const root = path.resolve(process.argv[2])
const fx = n => require(path.join(root, 'test/fixtures', n))
const semver = require(root)

const norm = o => {
  if (!o) return { loose: false, includePrerelease: false }
  if (typeof o !== 'object') return { loose: true, includePrerelease: false }
  return { loose: !!o.loose, includePrerelease: !!o.includePrerelease }
}
const out = {}
out.valid_versions = fx('valid-versions.js').map(([v, M, m, p, pre, build]) => ({ version: v, major: M, minor: m, patch: p, prerelease: pre.map(String), build }))
out.invalid_versions = fx('invalid-versions.js').filter(([v]) => typeof v === 'string').map(([v, reason, o]) => ({ version: v, reason, ...norm(o) }))
out.comparisons = fx('comparisons.js').map(([a, b, o]) => ({ greater: a, lesser: b, ...norm(o) }))
out.equality = fx('equality.js').map(([a, b, o]) => ({ a, b, ...norm(o) }))
out.range_include = fx('range-include.js').filter(([r, v]) => typeof r === 'string' && typeof v === 'string').map(([r, v, o]) => ({ range: r, version: v, ...norm(o) }))
out.range_exclude = fx('range-exclude.js').filter(([r, v]) => typeof r === 'string' && typeof v === 'string').map(([r, v, o]) => ({ range: r, version: v, ...norm(o) }))
out.range_parse = fx('range-parse.js').filter(([r]) => typeof r === 'string').map(([r, want, o]) => ({ range: r, want, ...norm(o) }))
fs.writeFileSync(process.argv[3], '{\n' + Object.keys(out).map(k => JSON.stringify(k) + ': [\n' + out[k].map(x => JSON.stringify(x)).join(',\n') + '\n]').join(',\n') + '\n}\n')

// Differential corpus: deterministic PRNG so the file is reproducible.
let seed = +process.env.SEED || 0x5eed1234
const rnd = n => { seed ^= seed << 13; seed >>>= 0; seed ^= seed >>> 17; seed ^= seed << 5; seed >>>= 0; return seed % n }
const pick = a => a[rnd(a.length)]
const nums = ['0', '1', '2', '3', '10', '01', '00', 'x', 'X', '*', '9007199254740991', '9007199254740992']
const pres = ['', '', '', '-0', '-alpha', '-alpha.1', '-beta.2', '-rc.1', '-1', '-01', 'beta', '-a.b.c', '-x', '-', '-alpha..1']
const builds = ['', '', '', '+build', '+b.1', '+001', '+']
const prefixes = ['', '', '', 'v', '=', 'v ', '= ', ' ']
const ops = ['', '', '=', '>', '>=', '<', '<=', '~', '^', '~>', '> ', '>= ', '~ ', '^ ', '=>', '<>']
const ver = () => {
  const parts = 1 + rnd(3)
  let s = pick(nums)
  for (let i = 1; i < parts; i++) s += '.' + pick(nums)
  if (parts === 3 || rnd(4) === 0) s += pick(pres) + pick(builds)
  return pick(prefixes) + s
}
const comp = () => pick(ops) + ver()
const set = () => {
  if (rnd(6) === 0) return ver() + pick([' - ', ' -', '-']) + ver()
  const n = 1 + rnd(3)
  const cs = []
  for (let i = 0; i < n; i++) cs.push(comp())
  return cs.join(pick([' ', ' ', '  ', '\t', ',']))
}
const range = () => {
  const n = 1 + rnd(3)
  const ss = []
  for (let i = 0; i < n; i++) ss.push(set())
  return ss.join(pick(['||', ' || ', ' ||']))
}
const testVer = () => {
  const n = () => pick(['0', '1', '2', '3', '4', '10', '11'])
  let s = `${n()}.${n()}.${n()}`
  if (rnd(3) === 0) s += pick(['-0', '-alpha', '-alpha.1', '-beta.2', '-rc.1', '-1', '-a.b.c', '-x'])
  return s
}
const modes = [{}, { loose: true }, { includePrerelease: true }, { loose: true, includePrerelease: true }]
const ranges = []
for (let i = 0; i < (+process.env.N || 2000); i++) {
  const r = range()
  const o = pick(modes)
  let parsed = null
  try { parsed = new semver.Range(r, o).range } catch (e) { parsed = null }
  const tests = []
  if (parsed !== null) {
    for (let j = 0; j < 8; j++) { const v = testVer(); tests.push([v, semver.satisfies(v, r, o)]) }
  }
  ranges.push({ range: r, ...norm(o), want: parsed, tests })
}
const versions = []
const nv = ['0', '1', '2', '10', '01', '9007199254740991', '9007199254740992']
const fullVer = () => pick(prefixes) + pick(nv) + '.' + pick(nv) + '.' + pick(nv) + pick(pres) + pick(builds)
for (let i = 0; i < 1000; i++) {
  const v = (rnd(4) === 0 ? ver() : fullVer()) + (rnd(8) === 0 ? pick(['', ' ', 'a', '.0', '-']) : '')
  const loose = rnd(2) === 0
  const p = semver.valid(v, { loose })
  versions.push({ version: v, loose, want: p })
}
const valid = versions.filter(v => v.want !== null && !v.loose).map(v => v.version)
const compares = []
for (let i = 0; i < 1000; i++) {
  const a = pick(valid), b = pick(valid)
  compares.push({ a, b, want: semver.compare(a, b) })
}
fs.writeFileSync(process.argv[4], '{"generator": ' + JSON.stringify('node-semver ' + require(path.join(root, 'package.json')).version) + ',\n' +
  ['ranges', 'versions', 'compares'].map(k => JSON.stringify(k) + ': [\n' + ({ ranges, versions, compares })[k].map(x => JSON.stringify(x)).join(',\n') + '\n]').join(',\n') + '\n}\n')

// SPDX-License-Identifier: AGPL-3.0-or-later

// Package pep440 implements Python package versions and version specifiers
// as defined by PEP 440 and the PyPA "Version specifiers" specification
// (https://packaging.python.org/en/latest/specifications/version-specifiers/).
//
// The behaviour follows the reference implementation, the Python
// "packaging" library (packaging.version.Version and
// packaging.specifiers.Specifier/SpecifierSet, release 25.0), because that is
// what pip and the PyPI ecosystem actually use. This includes:
//
//   - parsing with all alternative spellings (alpha/beta/c/pre/preview,
//     rev/r, implicit "-N" post releases, optional separators, a leading
//     "v", case-insensitivity and surrounding whitespace);
//   - normalization to the canonical form (Version.String);
//   - the total order of versions, including dev releases of pre and post
//     releases and the ordering rules of local version labels;
//   - specifiers (~=, ==, !=, <=, >=, <, >, ===, == and != with a ".*"
//     suffix) and specifier sets, including the pre-release exclusion
//     rules and the exclusive ordered comparison rules of < and >.
//
// Numeric components (epoch, release segments, pre/post/dev numbers and
// numeric local segments) have no size limit; they are kept as normalized
// decimal strings and compared numerically.
//
// Deliberate difference from packaging: input must be ASCII apart from
// surrounding whitespace. packaging accepts a few non-ASCII letters (for
// example U+017F and U+212A) because of Python's case-insensitive regular
// expression rules and then produces inconsistent results; such strings are
// rejected here as invalid.
package pep440

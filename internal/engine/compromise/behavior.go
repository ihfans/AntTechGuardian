// SPDX-License-Identifier: AGPL-3.0-or-later

package compromise

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// Kinds of secrets.
const (
	SecretAll        = "all"
	SecretNPM        = "npm_token"
	SecretPyPI       = "pypi_token"
	SecretGitHub     = "github_token"
	SecretGit        = "git_credentials"   // #nosec G101 -- a kind, not a credential
	SecretCloud      = "cloud_credentials" // #nosec G101 -- a kind, not a credential
	SecretSSH        = "ssh_key"
	SecretKubernetes = "kubernetes_credentials" // #nosec G101 -- a kind, not a credential
	SecretVault      = "vault_token"
	SecretDocker     = "container_registry_credentials"
	SecretEnv        = "environment_variables"
	SecretCI         = "ci_secrets"
	SecretBrowser    = "browser_data"
	SecretWallet     = "crypto_wallet"
	SecretChat       = "chat_session"
	SecretPasswords  = "password_store" // #nosec G101 -- a kind, not a credential
	SecretDatabase   = "database_credentials"
	SecretAPIKey     = "api_key"
	SecretSigning    = "private_key"
)

// GeneralSecrets are the kinds that are commonly within reach of code that
// runs on a developer machine or a CI runner. They are general advice and
// say nothing about a particular package.
var GeneralSecrets = []string{
	SecretNPM, SecretPyPI, SecretGitHub, SecretGit, SecretCloud, SecretSSH, SecretKubernetes, SecretVault,
	SecretDocker, SecretEnv, SecretCI, SecretDatabase, SecretAPIKey, SecretSigning, SecretBrowser, SecretPasswords,
}

// Behaviors other than theft that change the response.
const (
	// BehaviorSpreads: the malware publishes itself to other packages or
	// repositories the victim can write to.
	BehaviorSpreads = "spreads"
	// BehaviorPersists: it stays on the machine after the package is gone.
	BehaviorPersists = "persists"
	// BehaviorRemote: it runs code or commands chosen later by an attacker.
	BehaviorRemote = "remote_control"
	// BehaviorSteals: it takes credentials or secrets, without the
	// advisory naming a kind.
	BehaviorSteals = "steals_unspecified"
)

// Statement is a conclusion drawn from the text of an advisory.
type Statement struct {
	Kind     string
	Advisory domain.AdvisoryID
	// Excerpt is the text the conclusion is based on, untrusted and
	// possibly shortened.
	Excerpt string
}

type textRule struct {
	kind string
	// match must be found in a sentence, and near as well when set.
	match, near *regexp.Regexp
}

func rx(s string) *regexp.Regexp { return regexp.MustCompile(`(?i)` + s) }

var theft = rx(`\b(credentials?|secrets?|tokens?|keys?|metadata|steal\w*|stole\w*|exfil\w*|harvest\w*|scrap\w*|collects?)\b`)

var secretRules = []textRule{
	{SecretAll, rx(`\ball (of )?(the |its |your )?(secrets|credentials|keys|tokens)\b`), rx(`\b(rotat\w*|revok\w*|compromised)\b`)},
	{SecretNPM, rx(`\bnpm(js)?( (auth(entication)?|access|publish(ing)?|registry))?[ -](tokens?|credentials?)\b|\.npmrc\b|\bNPM_(CONFIG_)?(AUTH_?)?TOKEN\b|\btokens? for npm\b`), nil},
	{SecretPyPI, rx(`\bpypi( api)?[ -](tokens?|credentials?)\b|\.pypirc\b|\bTWINE_\w+|\bPYPI_\w*TOKEN\b`), nil},
	{SecretGitHub, rx(`\bgithub( \w+)?( \w+)?[ -](tokens?|credentials?|pats?)\b|\b(GITHUB|GH)_(TOKEN|PAT)\b|\bghp_|\btokens? for [^.]{0,30}\bgithub\b`), nil},
	{SecretGit, rx(`\.git-credentials\b|\.netrc\b|\bgit credentials?\b`), nil},
	{SecretCloud, rx(`\b(aws|gcp|azure|google cloud|gcloud|cloud (credentials?|secrets?|tokens?|keys?)|imds|169\.254\.169\.254)\b`), theft},
	{SecretSSH, rx(`\bssh( private)?[ -]?(keys?|credentials?)\b|\.ssh\b|\bid_(rsa|ed25519)\b`), nil},
	{SecretKubernetes, rx(`\bkubeconfigs?\b|\.kube\b|\bkubernetes\b|\bk8s\b`), theft},
	{SecretVault, rx(`\bvault\b|\.vault-token\b`), theft},
	{SecretDocker, rx(`\.docker\b|\bdocker\b`), rx(`\b(credentials?|secrets?|tokens?|config\.json)\b`)},
	{SecretEnv, rx(`\benv(ironment)?[ -]?(variables?|vars?)\b|\bprocess\.env\b|\bos\.environ\b|\bprintenv\b|(^|[^\w])\.env\b`), nil},
	{SecretCI, rx(`\bci(/cd)?( \w+)?[ -](secrets?|tokens?|credentials?)\b|\b(github )?actions secrets?\b|\bACTIONS_ID_TOKEN_REQUEST_\w+|\brunner'?s? secrets?\b`), nil},
	{SecretBrowser, rx(`\bbrowsers?\b`), rx(`\b(cookies?|passwords?|credentials?|history|login|extensions?|data|steal\w*|stores?)\b`)},
	{SecretWallet, rx(`\bwallets?\b|\bmnemonics?\b|\bseed phrases?\b|\bmetamask\b|\bkeystore files?\b`), nil},
	{SecretChat, rx(`\b(discord|telegram|slack|whatsapp)( (account|auth|user|session|access))? (tokens?|sessions?|credentials?)\b`), nil},
	{SecretPasswords, rx(`\bpassword (managers?|stores?|vaults?)\b|\bkeychains?\b|\bbitwarden\b|\b1password\b|\bkeyrings?\b`), nil},
	{SecretDatabase, rx(`\b(database|db) (credentials?|passwords?|connection strings?|urls?)\b|\bconnection strings?\b`), nil},
	{SecretAPIKey, rx(`\bapi[ _-]?(keys?|tokens?)\b`), nil},
	{SecretSigning, rx(`\b(gpg|pgp|tls|signing|certificate)( private)? keys?\b|\bcertificate files?\b`), nil},
}

var behaviorRules = []textRule{
	{BehaviorSpreads, rx(`\bworm\b|\bself-?(propagat|replicat|spread)\w*|\bprop[ao]gat\w*|\b(publish|infect)\w* [^.]{0,60}\b(other|every|all) [^.]{0,20}packages?\b`), nil},
	{BehaviorPersists, rx(`\bpersist(s|ed|ence|ent|ently)?\b|\bsystemd\b|\blaunchagents?\b|\bcron(tab| job)\b|\bstartup folder\b|\bscheduled task\b|\bno guarantee that removing\b`), nil},
	{BehaviorRemote, rx(`\bback-?door\w*|\breverse shell\b|\bremote (code|shell|access|command)\w*|\bcommand[ -]and[ -]control\b|\bC2\b|\bsecond[ -]stage\b|\bdownloads? and (runs?|executes?)\b`), nil},
	{BehaviorSteals, rx(`\b(steal\w*|exfil\w*|harvest\w*|infostealer|info stealer|stealer)\b`), nil},
}

// denial marks a sentence in which an analyst lists what was not found.
var denial = rx(`^\W*(no|neither|none)\b`)

// denied reports, for the text before a match, that the sentence says the
// thing was not there. It is narrow on purpose: "reads .npmrc without
// consent" and "no reason to read .ssh" describe theft.
var denied = rx(`(,|;|\band|\bor) no (\w+ ){0,2}$|\b(does|do|did) not (contain|exhibit)\b[^;:]*$`)

// maxText bounds how much advisory text is analyzed.
const (
	maxText    = 256 << 10
	maxExcerpt = 240
)

// sentences splits advisory text. Bullet points and lines count as
// sentences of their own only when separated by an empty line or a bullet,
// since the text is wrapped.
func sentences(text string) []string {
	if len(text) > maxText {
		text = strings.ToValidUTF8(text[:maxText], "")
	}
	var out []string
	var cur strings.Builder
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			out = append(out, s)
		}
		cur.Reset()
	}
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "---") || strings.HasPrefix(line, "_-=") {
			flush()
			continue
		}
		if strings.HasPrefix(line, "- ") || strings.HasPrefix(line, "* ") {
			flush()
		}
		for {
			i := strings.Index(line, ". ")
			if i < 0 {
				break
			}
			cur.WriteString(line[:i+1])
			flush()
			line = line[i+2:]
		}
		cur.WriteString(line + " ")
	}
	flush()
	return out
}

// excerpt shortens a sentence around the match at from:to.
func excerpt(s string, from, to int) string {
	if utf8.RuneCountInString(s) <= maxExcerpt {
		return s
	}
	start := max(0, from-maxExcerpt/2)
	end := min(len(s), max(to, start+maxExcerpt))
	end = min(end, start+2*maxExcerpt)
	for start > 0 && !utf8.RuneStart(s[start]) {
		start--
	}
	for end < len(s) && !utf8.RuneStart(s[end]) {
		end++
	}
	out := strings.TrimSpace(s[start:end])
	if start > 0 {
		out = "..." + out
	}
	if end < len(s) {
		out += "..."
	}
	return out
}

// find returns the first match that the sentence does not deny.
func (r textRule) find(s string) []int {
	for _, loc := range r.match.FindAllStringIndex(s, 100) {
		if !denied.MatchString(s[max(0, loc[0]-maxExcerpt):loc[0]]) {
			return loc
		}
	}
	return nil
}

func applyRules(rules []textRule, id domain.AdvisoryID, sents []string) []Statement {
	var out []Statement
	for _, r := range rules {
		for _, s := range sents {
			if denial.MatchString(s) {
				continue
			}
			loc := r.find(s)
			if loc == nil || r.near != nil && !r.near.MatchString(s) {
				continue
			}
			out = append(out, Statement{Kind: r.kind, Advisory: id, Excerpt: excerpt(s, loc[0], loc[1])})
			break
		}
	}
	return out
}

// addStatements appends the statements of kinds that are not listed yet.
func addStatements(list, more []Statement) []Statement {
	for _, m := range more {
		if !slices.ContainsFunc(list, func(s Statement) bool { return s.Kind == m.Kind }) {
			list = append(list, m)
		}
	}
	return list
}

# Responding to a malicious package

Indonesian version: [incident-response.id.md](incident-response.id.md)

`antguard scan` reported a malicious package (`MAL-...`). This page says what to do next, in order. It is general guidance and does not replace your organisation's incident process.

> **Removing the package is not enough.** Malicious packages often run while they are being installed. By the time a scanner reports one, its code may already have copied secrets, changed other files or installed something that stays on the machine. Treat every environment that installed the package as compromised until you know better.

## 1. Contain

1. Stop installing. Pause CI pipelines and deployments of the affected project, and tell the team not to run `npm install`, `pip install` or a build.
2. Disconnect affected developer machines and self-hosted runners from the network. Do not switch them off or wipe them yet: evidence in memory and on disk would be lost.
3. Do not log in to anything from an affected machine. Malware that is still running also sees new secrets.

## 2. Preserve evidence

- Keep the lockfile, the CI logs, the package manager caches and the report (`antguard scan --output json`).
- Note times in UTC: when the version entered the lockfile, when it was removed, and which installs ran in between.
- Do not run the package again to see what it does.

## 3. Find out who installed it

`antguard explain MAL-...` shows since when the version has been in the committed lockfile. Use that date as a starting point, not as proof:

- The date comes from the git commit. Its author can set it to anything, and a branch or an uncommitted lockfile may have contained the version earlier.
- Someone may have installed the version without the lockfile, for example globally or in another project.

The same command shows installed copies of the package below the scanned directory, in `node_modules`, virtual environments and other directories with installed Python packages, also after the lockfile was cleaned. Run it in each checkout and on each machine that may have installed the package:

- **A copy with a listed version** means that the package was installed there, so its install scripts may have run. Treat the machine as compromised. Keep the copy as evidence and do not run it.
- **A copy marked "check it"** has a version that could not be read, or a `package.json` that names another package. Look at the file by hand.
- **No copy** says nothing about the past: a later install may have removed it. Read what the output lists as not looked at, such as links out of the directory. Global installs, package manager caches and container images are never searched.

If the advisory records the hash of the malicious package file, the output also says whether your lockfile names that very file. A different hash is not an all-clear: the advisory may describe only one of several files.

If the finding says that the file has the hash of a package file recorded "under another name", the package in your lockfile is the same archive as the one in the advisory. Follow these steps for the name in your lockfile. Names, versions and dates in the advisory text are those of the other package.

Then list every place that installed dependencies in that period: developer machines, CI jobs (hosted runners too: their secrets were within reach even though the machine is gone), container images built then, and servers that install at deployment. Search other repositories for the same package and version.

## 4. Rotate secrets

Work **from a clean machine**. Revoke the old secret, do not only create a new one.

- `antguard` lists the kinds of secrets the advisory text mentions. That list is a conclusion from the text and can be incomplete. If the advisory gives no details, the general list applies.
- Start with secrets that can publish or deploy: npm, PyPI and other registry tokens, GitHub and GitLab tokens, cloud credentials, CI secrets, signing keys.
- Then SSH keys, Kubernetes and Vault credentials, container registry logins, database passwords, API keys in `.env` files, and passwords and sessions stored in browsers and password managers.
- End active sessions and remove OAuth applications, deploy keys and tokens you do not recognise.
- `antguard` never reads or prints your secrets. Which secrets an environment held is something you have to list yourself.

## 5. Look for what the attacker did

- **Workflows.** Review all files under `.github/workflows/` on every branch, not only the ones `antguard` lists, and self-hosted runners you did not register.
- **Repositories.** Look for new repositories, branches, commits, collaborators and webhooks, and private repositories that became public.
- **Published packages.** Compare the published versions of your own packages with your releases. Some malware publishes itself with stolen tokens. If you find a version you did not publish, report it to the registry and warn your users.
- **Cloud and registry audit logs.** Check for the use of old secrets since the date from step 3.
- **Network logs.** The advisory may list domains, IP addresses and URLs. `antguard` does not check these.

## 6. Clean up and rebuild

1. Go to a version the advisory does not list, or remove the package. Update the lockfile and review its diff.
2. Reinstall affected developer machines and self-hosted runners instead of cleaning them, above all when the advisory mentions persistence or a backdoor.
3. Delete `node_modules`, virtual environments, package manager caches and CI caches, and rebuild container images without the build cache.
4. Run `antguard db update` and scan again.
5. Notify those affected. If personal data or customer systems were within reach, legal reporting duties may apply.

## 7. Prevent the next one

- Install from the lockfile (`npm ci`) and disable install scripts where possible (`npm ci --ignore-scripts`).
- Keep the [release cooldown](release-cooldown.md) on: many malicious versions are removed within days.
- Give CI jobs only the secrets they need, with short lifetimes. Prefer OIDC and trusted publishing to stored tokens.

## What antguard does not tell you

- **No traces is not proof of safety.** `antguard` searches the scanned directory for file hashes and file names recorded in the advisory, and for workflow names from public reports about a campaign the advisory names. Most advisories record few or none, and malware can change or delete its files.
- A match on a file **name** alone can be a coincidence. Review the content and history of the file.
- It does not inspect the rest of the machine, running processes, other branches, or your accounts.
- "Since: unknown" means the history could not answer the question, for example in a shallow clone. It does not mean "recently".

How the guidance is made is described in [ADR-0028](adr/0028-compromise-guidance.md) and [ADR-0066](adr/0066-installed-copies-and-package-hashes.md).

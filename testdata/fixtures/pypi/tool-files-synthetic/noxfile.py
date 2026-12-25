# Synthetic noxfile. The scan never runs it.
import nox

raise SystemExit("a scan must never run this file")


@nox.session
def tests(session):
    session.install("pytest")
    session.run("pytest")

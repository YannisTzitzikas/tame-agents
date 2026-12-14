# Pull request to perma-id/w3id.org

The folder `ids/tame/` next to this file is what goes into the w3id repository, at the same path
(w3id.org serves identifiers only from `ids/`): `ids/tame/.htaccess` (the redirect rules) and
`ids/tame/README.md` (what the IDs are, who maintains them). The pull request is
https://github.com/perma-id/w3id.org/pull/7456; its branch is `master` of the fork
YannisTzitzikas/w3id.org.

## Before submitting

1. Rerun `make_ontology_docs.py` (from poc/poc) so that docs/ matches the release.
2. Every released version needs its tag in `tame-agents`, so that `https://w3id.org/tame/aco/X.Y` resolves:

```powershell
git tag -a v0.7 -m "ACO 0.7"
```

```powershell
git push origin v0.7
```

3. Optionally add Grigorios Tsagkatakis's GitHub handle to `ids/tame/README.md`.

## Submitting (GitHub CLI, from any folder outside this repository)

```powershell
gh repo fork perma-id/w3id.org --clone --default-branch-only
```

```powershell
cd w3id.org; git checkout -b tame
```

```powershell
Copy-Item -Recurse "<path to agent-governance>\poc\poc\ontology\w3id\ids\tame" .\ids\tame
```

```powershell
git add ids/tame; git commit -m "Add /tame (TAME project: Agent Contract Ontology)"; git push -u origin tame
```

```powershell
gh pr create --repo perma-id/w3id.org --title "Add /tame (TAME: Agent Contract Ontology)" --body-file "<path to agent-governance>\poc\poc\ontology\w3id\PR_BODY.md"
```

(On the GitHub web site instead: fork perma-id/w3id.org, use "Add file > Upload files" to add the
folder `ids/tame/` with its two files, and open a pull request with the text of `PR_BODY.md`.)

## After the merge

The maintainers usually merge within a few days. Then check:

```powershell
curl.exe -sIL https://w3id.org/tame/aco | Select-String "HTTP/|location"
```

It should answer 303 and end at the raw `aco.ttl` on GitHub. The pull-request checker of w3id.org
warns against redirects to GitHub `/blob/` pages, so browsers get the raw Turtle file too.

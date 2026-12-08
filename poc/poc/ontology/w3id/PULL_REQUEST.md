# Pull request to perma-id/w3id.org

The folder `tame/` next to this file is what goes into the w3id repository:
`tame/.htaccess` (the redirect rules) and `tame/README.md` (what the IDs are, who maintains them).

## Before submitting

1. Push a release tag `v0.3` in `tame-agents`, so that `https://w3id.org/tame/aco/0.3` resolves:

```powershell
git tag -a v0.3 -m "ACO 0.3"
```

```powershell
git push origin v0.3
```

2. Optionally add Grigorios Tsagkatakis's GitHub handle to `tame/README.md`.

## Submitting (GitHub CLI, from any folder outside this repository)

```powershell
gh repo fork perma-id/w3id.org --clone --default-branch-only
```

```powershell
cd w3id.org; git checkout -b tame
```

```powershell
Copy-Item -Recurse "<path to agent-governance>\poc\poc\ontology\w3id\tame" .\tame
```

```powershell
git add tame; git commit -m "Add /tame (TAME project: Agent Contract Ontology)"; git push -u origin tame
```

```powershell
gh pr create --repo perma-id/w3id.org --title "Add /tame (TAME: Agent Contract Ontology)" --body-file "<path to agent-governance>\poc\poc\ontology\w3id\PR_BODY.md"
```

(On the GitHub web site instead: fork perma-id/w3id.org, use "Add file > Upload files" to add the
folder `tame/` with its two files, and open a pull request with the text of `PR_BODY.md`.)

## After the merge

The maintainers usually merge within a few days. Then check:

```powershell
curl.exe -sIL https://w3id.org/tame/aco | Select-String "HTTP/|location"
```

It should answer 303 and end at the raw `aco.ttl` on GitHub; a browser should land on the GitHub page.

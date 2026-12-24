# Guardara for Go

Read your organization's findings, issues, attack paths, SBOMs and compliance standing from
[Guardara AI](https://www.guardara.ai). The API is read-only, so nothing you do with this client
changes your data.

- [API reference](https://api.guardara.ai): every endpoint, filter and field
- [Developer guides](https://developer.guardara.ai): syncing to a SIEM, tickets, SBOMs, compliance

## Install

You need Go 1.24 or later. The client uses only the standard library.

```sh
go get github.com/guardara/guardara-go@v0.1.0
```

## Use it

Create a token in Guardara AI under **Settings → API** (owners and admins), and put it in the
`GUARDARA_API_TOKEN` environment variable.

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/guardara/guardara-go"
)

func main() {
	ctx := context.Background()
	client, err := guardara.New()
	if err != nil {
		log.Fatal(err)
	}
	critical := guardara.IssuesFilter{Severity: guardara.SeverityCritical}
	for issue, err := range client.Issues(critical).All(ctx) {
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(issue.Title, issue.TopFinding)
	}
}
```

| Method | What you get | Scope |
| --- | --- | --- |
| `Token` | The organization and scopes of your token | none |
| `Findings` | What Guardara Sensor found | `findings:read` |
| `CloudChecks` | Check results on connected cloud accounts | `findings:read` |
| `Issues` | Findings grouped by the thing to fix | `findings:read` |
| `AttackPaths` | Up to 200 attack paths, most severe first | `attack-paths:read` |
| `Fixes` | The 25 changes that break the most attack paths | `attack-paths:read` |
| `SBOMs` | SBOMs your pipelines sent | `sboms:read` |
| `SBOM` | One SBOM with its packages | `sboms:read` |
| `SBOMDocument` | One SBOM as CycloneDX or SPDX | `sboms:read` |
| `Compliance` | Standing on each framework | `compliance:read` |

A field that the API can answer with `null` is a pointer, such as `finding.RiskScore`, or a nil list
or map, such as `issue.Tags`.

## Lists

`Findings`, `CloudChecks`, `Issues` and `SBOMs` return a list that is fetched a page at a time as
you loop:

- `All(ctx)` loops over every record.
- `Pages(ctx)` loops over the pages, for when you save `NextCursor` and carry on later with `After`.
- `Take(ctx, n)` returns the first `n` records, asking for no more than it needs.
- `PageSize(n)` sets how many records to fetch at a time, up to 500, which is the default.

An error ends a loop, so check it on each turn as above.

## Errors

```go
_, err = client.Compliance(ctx, guardara.ComplianceFilter{Framework: "no-such-framework"})
var failure *guardara.APIError
if errors.As(err, &failure) {
	fmt.Println(failure.Status, failure.Message)
}
```

A rate limit (120 requests a minute for each token), a server error or a lost connection is tried
again up to four times, waiting as long as the API asks. Change that with
`guardara.WithMaxRetries(0)`.

## Work on it

```sh
go vet ./... && go test -race ./...
```

`models.go` is generated from the [OpenAPI description](https://github.com/guardara/api). To change
a type, change it there.

## License

[MIT](LICENSE)

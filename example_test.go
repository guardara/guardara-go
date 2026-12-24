package guardara_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/guardara/guardara-go"
)

func Example() {
	ctx := context.Background()
	client, err := guardara.New() // reads GUARDARA_API_TOKEN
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

func ExamplePages_Pages() {
	ctx := context.Background()
	client, err := guardara.New()
	if err != nil {
		log.Fatal(err)
	}
	yesterday := time.Now().AddDate(0, 0, -1)
	changed := client.Findings(guardara.FindingsFilter{UpdatedSince: yesterday}).PageSize(100)
	for page, err := range changed.Pages(ctx) {
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(len(page.Data), "findings")
	}
}

func ExampleAPIError() {
	ctx := context.Background()
	client, err := guardara.New()
	if err != nil {
		log.Fatal(err)
	}
	_, err = client.Compliance(ctx, guardara.ComplianceFilter{Framework: "no-such-framework"})
	var failure *guardara.APIError
	if errors.As(err, &failure) {
		fmt.Println(failure.Status, failure.Message)
	}
}

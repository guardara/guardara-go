package guardara

import (
	"context"
	"fmt"
	"iter"
	"strconv"
)

// Page is one page of a list.
type Page[T any] struct {
	Data []T `json:"data"`
	// Give NextCursor to After to start from the next page. Nil on the last page.
	NextCursor *string `json:"next_cursor"`
}

// Pages is a list the API returns in pages. Nothing is asked for until you loop over it, and
// each loop starts again from the first page.
type Pages[T any] struct {
	client *Client
	path   string
	params query
	after  string
	size   int
}

func pages[T any](c *Client, path string, params query) Pages[T] {
	return Pages[T]{client: c, path: path, params: params, size: largestPage}
}

// After starts from the page after a NextCursor you saved.
func (p Pages[T]) After(cursor string) Pages[T] {
	p.after = cursor
	return p
}

// PageSize sets how many records to fetch at a time, up to 500, which is the default.
func (p Pages[T]) PageSize(size int) Pages[T] {
	p.size = size
	return p
}

// All loops over every record, fetching pages as it goes. An error ends the loop.
func (p Pages[T]) All(ctx context.Context) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		for page, err := range p.Pages(ctx) {
			if err != nil {
				var none T
				yield(none, err)
				return
			}
			for _, record := range page.Data {
				if !yield(record, nil) {
					return
				}
			}
		}
	}
}

// Pages loops over the pages themselves, for when you save NextCursor to carry on later. An
// error ends the loop.
func (p Pages[T]) Pages(ctx context.Context) iter.Seq2[Page[T], error] {
	return func(yield func(Page[T], error) bool) {
		if p.size < 1 || p.size > largestPage {
			yield(Page[T]{}, fmt.Errorf("guardara: the page size is 1 to %d, not %d", largestPage, p.size))
			return
		}
		params := query{"limit": strconv.Itoa(p.size), "after": p.after}
		for name, value := range p.params {
			params[name] = value
		}
		for {
			page, err := get[Page[T]](ctx, p.client, p.path, params)
			if !yield(page, err) || err != nil || page.NextCursor == nil {
				return
			}
			params["after"] = *page.NextCursor
		}
	}
}

// Take returns the first n records, asking for no more than it needs.
func (p Pages[T]) Take(ctx context.Context, n int) ([]T, error) {
	if n < 1 {
		return nil, nil
	}
	p.size = min(p.size, n)
	taken := make([]T, 0, max(p.size, 0))
	for record, err := range p.All(ctx) {
		if err != nil {
			return taken, err
		}
		if taken = append(taken, record); len(taken) == n {
			break
		}
	}
	return taken, nil
}

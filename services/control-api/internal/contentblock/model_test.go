package contentblock

import (
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestNormalize(t *testing.T) {
	site := uuid.New()
	cases := []struct {
		input Input
		host  string
		path  string
		err   error
	}{
		{Input{SiteID: nil, Match: "url", Target: "https://IMG.Example.com/a/../b.jpg?x=1", Reason: "r"}, "img.example.com", "/b.jpg", nil},
		{Input{SiteID: nil, Match: "url_prefix", Target: "img.example.com/upload/", Reason: "r"}, "img.example.com", "/upload/", nil},
		{Input{SiteID: &site, Match: "path_prefix", Target: "/videos//", ResourceType: "video", Reason: "r"}, "", "/videos/", nil},
		{Input{SiteID: nil, Match: "path", Target: "/a.jpg", Reason: "r"}, "", "", ErrInvalidInput},
		{Input{SiteID: &site, Match: "path", Target: "a.jpg", Reason: "r"}, "", "", ErrInvalidInput},
		{Input{SiteID: &site, Match: "url", Target: "ftp://a.example.com/x", Reason: "r"}, "", "", ErrInvalidInput},
		{Input{SiteID: &site, Match: "path", Target: "/a.jpg", ResourceType: "pdf", Reason: "r"}, "", "", ErrInvalidInput},
		{Input{SiteID: &site, Match: "path", Target: "/a.jpg", Reason: " "}, "", "", ErrInvalidInput},
	}
	for index, test := range cases {
		got, err := normalize(test.input)
		if !errors.Is(err, test.err) || (err == nil && (got.host != test.host || got.path != test.path)) {
			t.Fatalf("case %d: got %+v, %v", index, got, err)
		}
	}
}

func TestWildcardOf(t *testing.T) {
	if wildcardOf("img.example.com") != "*.example.com" || wildcardOf("localhost") != "" {
		t.Fatal("wildcardOf")
	}
}

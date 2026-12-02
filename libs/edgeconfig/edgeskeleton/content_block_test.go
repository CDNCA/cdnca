package edgeskeleton

import (
	"strings"
	"testing"

	"github.com/cdnca/cdnca/libs/edgeconfig/edgesite"
)

// the content blocking wait variable (survives ngx.exec) and configure's
// content_block exist only on a node with a content blocking site.
func TestRenderContentBlock(t *testing.T) {
	variable, option := `set $cdnca_content_block_wait "";`, "      content_block = true,\n"
	off := render(t, testInput())
	if strings.Contains(off, variable) || strings.Contains(off, option) {
		t.Fatal("content blocking rendered while off")
	}
	input := testInput()
	input.ContentBlock = true
	on := render(t, input)
	if strings.Count(on, variable) != 1 || !strings.Contains(on, option) {
		t.Fatal("content blocking on: variable or configure option missing")
	}
	sites := []edgesite.Site{{}, {ContentBlock: &edgesite.ContentBlock{}}}
	if !ContentBlockFromSites(sites) || ContentBlockFromSites(sites[:1]) {
		t.Fatal("ContentBlockFromSites")
	}
}

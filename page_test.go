package pdf

import (
	"bytes"
	"fmt"
	"slices"
	"sort"
	"testing"
)

func pageTreeReader(objects ...string) *Reader {
	r := &Reader{}
	setObjects(r, objects...)
	r.trailer = Object{Kind: Dict, DictVal: map[string]Object{
		"Root": {Kind: Dict, DictVal: map[string]Object{
			"Pages": {Kind: Indirect, PtrVal: objptr{id: 1}},
		}},
	}}
	return r
}

func TestReaderPage(t *testing.T) {
	r := pageTreeReader(
		"<< /Type /Pages /Count 20 /Kids [2 0 R 3 0 R] >>",
		"<< /Type /Pages /Count 0 /Kids [4 0 R 5 0 R] >>",
		"<< /Type /Page /Parent 1 0 R >>",
		"<< /Type /Page /Parent 2 0 R >>",
		"<< /Type /Page /Parent 2 0 R >>",
	)
	if got := r.NumPage(); got != 20 {
		t.Fatalf("declared page count = %d, want 20", got)
	}
	for i, id := range []uint32{4, 5, 3} {
		if got := r.Page(i + 1).V.GetPtr().GetID(); got != id {
			t.Errorf("Page(%d) = object %d, want %d", i+1, got, id)
		}
	}
	for _, n := range []int{-1, 0, 4} {
		if !r.Page(n).V.IsNull() {
			t.Errorf("Page(%d) should be empty", n)
		}
	}
}

func TestPagesEarlyStopAndRestart(t *testing.T) {
	r := pageTreeReader(
		"<< /Type /Pages /Kids [2 0 R 3 0 R] >>",
		"<< /Type /Page >>",
		"<< /Type /Page >>",
	)
	pages := r.Pages()
	for page := range pages {
		if page.V.ptr.id != 2 {
			t.Fatal("wrong first page")
		}
		break
	}
	if _, ok := r.objCache[3]; ok {
		t.Fatal("read second page after break")
	}
	for pass := 0; pass < 2; pass++ {
		var got []uint32
		for page := range pages {
			got = append(got, page.V.ptr.id)
		}
		if !slices.Equal(got, []uint32{2, 3}) {
			t.Fatalf("pass %d: pages %v", pass, got)
		}
	}
}

func TestPagesRepeatedReferences(t *testing.T) {
	r := pageTreeReader(
		"<< /Type /Pages /Kids [2 0 R 3 0 R 2 0 R] >>",
		"<< /Type /Pages /Kids [1 0 R 3 0 R] >>",
		"<< /Type /Page >>",
	)
	if pages := slices.Collect(r.Pages()); len(pages) != 1 || pages[0].V.ptr.id != 3 {
		t.Fatalf("expected just page 3, got %d pages", len(pages))
	}
}

func TestPagesDirectEntries(t *testing.T) {
	r := pageTreeReader(
		"<< /Type /Pages /Kids 2 0 R >>",
		"[null 99 0 R << /Type /Page /N 1 >> << /Type /Page /N 2 >>]",
	)
	var got []int64
	for p := range r.Pages() {
		got = append(got, p.V.Key("N").Int64())
	}
	if !slices.Equal(got, []int64{1, 2}) {
		t.Fatalf("direct pages = %v", got)
	}
}

func TestPagesEmpty(t *testing.T) {
	for _, r := range []*Reader{{}, pageTreeReader("<< /Type /Pages >>")} {
		if len(slices.Collect(r.Pages())) != 0 {
			t.Error("unexpected pages")
		}
	}
}

func TestPageInheritance(t *testing.T) {
	pages := Object{Kind: Dict, DictVal: make(map[string]Object)}
	page := Object{Kind: Dict, DictVal: make(map[string]Object)}

	pages.DictVal["MediaBox"] = Object{Kind: Array, ArrayVal: []Object{{Kind: Integer, Int64Val: 0}, {Kind: Integer, Int64Val: 0}, {Kind: Integer, Int64Val: 612}, {Kind: Integer, Int64Val: 792}}}
	page.DictVal["Parent"] = Object{Kind: Dict, DictVal: pages.DictVal} // simplified for test

	p := Page{V: Value{obj: page}}
	mb := p.findInherited("MediaBox")
	if mb.Kind() != Array || mb.Len() != 4 {
		t.Errorf("MediaBox inheritance failed: got %v", mb)
	}
}

func TestFontMethods(t *testing.T) {
	v := Object{Kind: Dict, DictVal: make(map[string]Object)}
	v.DictVal["BaseFont"] = Object{Kind: Name, NameVal: "Helvetica"}
	v.DictVal["FirstChar"] = Object{Kind: Integer, Int64Val: 32}
	v.DictVal["LastChar"] = Object{Kind: Integer, Int64Val: 126}
	v.DictVal["Widths"] = Object{Kind: Array, ArrayVal: []Object{}}

	f := Font{V: Value{obj: v}}
	if f.BaseFont() != "Helvetica" {
		t.Errorf("BaseFont mismatch: %q", f.BaseFont())
	}
	if f.FirstChar() != 32 {
		t.Errorf("FirstChar mismatch: %d", f.FirstChar())
	}
	if f.LastChar() != 126 {
		t.Errorf("LastChar mismatch: %d", f.LastChar())
	}
}

func TestPageResources(t *testing.T) {
	res := Object{Kind: Dict, DictVal: make(map[string]Object)}
	fonts := Object{Kind: Dict, DictVal: make(map[string]Object)}
	f1 := Object{Kind: Dict, DictVal: map[string]Object{"BaseFont": {Kind: Name, NameVal: "F1"}}}
	fonts.DictVal["F1"] = f1
	res.DictVal["Font"] = fonts

	page := Object{Kind: Dict, DictVal: make(map[string]Object)}
	page.DictVal["Resources"] = res

	p := Page{V: Value{obj: page}}
	if p.Resources().Kind() != Dict {
		t.Error("Resources() failed")
	}

	fNames := p.Fonts()
	if len(fNames) != 1 || fNames[0] != "F1" {
		t.Errorf("Fonts() failed: got %v", fNames)
	}

	font := p.Font("F1")
	if font.BaseFont() != "F1" {
		t.Errorf("Font(F1) failed: got %q", font.BaseFont())
	}
}

func TestOutline(t *testing.T) {
	// Root -> Outlines -> First -> Next
	//             |
	//           Title

	child2 := Object{Kind: Dict, DictVal: map[string]Object{
		"Title": {Kind: String, StringVal: "Chapter 2"},
	}}
	child1 := Object{Kind: Dict, DictVal: map[string]Object{
		"Title": {Kind: String, StringVal: "Chapter 1"},
		"Next":  child2,
	}}
	outlines := Object{Kind: Dict, DictVal: map[string]Object{
		"First": child1,
	}}
	root := Object{Kind: Dict, DictVal: map[string]Object{
		"Outlines": outlines,
	}}

	r := &Reader{}
	r.trailer = Object{Kind: Dict, DictVal: map[string]Object{"Root": root}}

	out := r.Outline()
	if len(out.Child) != 2 {
		t.Fatalf("expected 2 top-level outline entries, got %d", len(out.Child))
	}
	if out.Child[0].Title != "Chapter 1" {
		t.Errorf("expected Chapter 1, got %q", out.Child[0].Title)
	}
	if out.Child[1].Title != "Chapter 2" {
		t.Errorf("expected Chapter 2, got %q", out.Child[1].Title)
	}
}

func TestTextHorizontalSort(t *testing.T) {
	th := TextHorizontal{
		{S: "B", X: 20, Y: 10},
		{S: "A", X: 10, Y: 10},
		{S: "C", X: 10, Y: 20},
	}
	sort.Sort(th)
	// Order: C (10, 20), A (10, 10), B (20, 10)
	if th[0].S != "C" || th[1].S != "A" || th[2].S != "B" {
		t.Errorf("Horizontal sort failed: got %v", th)
	}
	// Coverage for Swap
	th.Swap(0, 1)
	if th[0].S != "A" {
		t.Errorf("Swap failed")
	}
}

func TestTextVerticalSort(t *testing.T) {
	tv := TextVertical{
		{S: "B", X: 10, Y: 10},
		{S: "A", X: 10, Y: 20},
		{S: "C", X: 20, Y: 10},
	}
	sort.Sort(tv)
	if tv[0].S != "A" || tv[1].S != "B" || tv[2].S != "C" {
		t.Errorf("Vertical sort failed: %v", tv)
	}
	// Coverage for Swap
	tv.Swap(0, 1)
	if tv[0].S != "B" {
		t.Errorf("Swap failed")
	}
}

func TestPageSortingLen(t *testing.T) {
	tv := TextVertical{{S: "A"}}
	if tv.Len() != 1 {
		t.Error("Vertical Len failure")
	}
	th := TextHorizontal{{S: "A"}}
	if th.Len() != 1 {
		t.Error("Horizontal Len failure")
	}
}

func TestPageContent(t *testing.T) {
	// Mock font with Widths
	fontDict := Object{Kind: Dict, DictVal: map[string]Object{
		"Type":      {Kind: Name, NameVal: "Font"},
		"Subtype":   {Kind: Name, NameVal: "Type1"},
		"BaseFont":  {Kind: Name, NameVal: "Helvetica"},
		"FirstChar": {Kind: Integer, Int64Val: 65},
		"LastChar":  {Kind: Integer, Int64Val: 66},
		"Widths":    {Kind: Array, ArrayVal: []Object{{Kind: Integer, Int64Val: 600}, {Kind: Integer, Int64Val: 600}}},
	}}

	res := Object{Kind: Dict, DictVal: map[string]Object{
		"Font": {Kind: Dict, DictVal: map[string]Object{"F1": fontDict}},
	}}

	data := []byte("BT /F1 12 Tf 10 20 Td (AB) Tj ET")
	r := &Reader{f: bytes.NewReader(data)}

	page := Object{Kind: Dict, DictVal: map[string]Object{
		"Resources": res,
		"Contents": {
			Kind:         Stream,
			DictVal:      map[string]Object{"Length": {Kind: Integer, Int64Val: int64(len(data))}},
			StreamOffset: 0,
		},
	}}

	p := Page{V: Value{r: r, obj: page}}
	content := p.Content()

	if len(content.Text) != 2 {
		t.Errorf("expected 2 characters, got %d", len(content.Text))
	}

	// 'A' is 65.
	if content.Text[0].S != "A" {
		t.Errorf("expected A, got %q", content.Text[0].S)
	}
}

func TestReadCmap(t *testing.T) {
	// Simple CMap: 16-bit to 16-bit mapping
	data := []byte(`
1 begincodespacerange
  <0041> <0041>
endcodespacerange
1 beginbfrange
  <0041> <0041> <0042>
endbfrange
`) // A -> B
	r := &Reader{f: bytes.NewReader(data)}
	strm := Value{
		r: r,
		obj: Object{
			Kind:         Stream,
			DictVal:      map[string]Object{"Length": {Kind: Integer, Int64Val: int64(len(data))}},
			StreamOffset: 0,
		},
	}

	cmap := readCmap(strm)
	if cmap == nil {
		t.Fatal("readCmap returned nil")
	}

	decoded := cmap.Decode("\x00\x41")
	if decoded != "B" {
		t.Errorf("expected B, got %q", decoded)
	}
}

func TestFontWidth(t *testing.T) {
	// Simple font with Widths
	v := Object{Kind: Dict, DictVal: map[string]Object{
		"BaseFont":  {Kind: Name, NameVal: "Helvetica"},
		"FirstChar": {Kind: Integer, Int64Val: 32},
		"LastChar":  {Kind: Integer, Int64Val: 33},
		"Widths": {Kind: Array, ArrayVal: []Object{
			{Kind: Integer, Int64Val: 278},
			{Kind: Integer, Int64Val: 278},
		}},
	}}
	f := Font{V: Value{obj: v}}

	if f.Width(32) != 278 {
		t.Errorf("expected 278, got %f", f.Width(32))
	}
	if f.Width(34) != 0 {
		t.Errorf("expected 0 for out of range, got %f", f.Width(34))
	}
}

func TestEncoders(t *testing.T) {
	tests := []struct {
		name     string
		encoding string
	}{
		{"WinAnsi", "WinAnsiEncoding"},
		{"MacRoman", "MacRomanEncoding"},
		{"Identity-H", "Identity-H"},
		{"Unknown", "UnknownEncoding"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := Font{V: Value{obj: Object{Kind: Dict, DictVal: map[string]Object{
				"Encoding": {Kind: Name, NameVal: tt.encoding},
			}}}}
			enc := f.Encoder()
			if enc == nil {
				t.Errorf("%s: Encoder() returned nil", tt.name)
			}
			// Test decode (nopEncoder or byteEncoder)
			_ = enc.Decode("A")
		})
	}
}

func TestFontWidths(t *testing.T) {
	v := Object{Kind: Dict, DictVal: map[string]Object{
		"Widths": {Kind: Array, ArrayVal: []Object{
			{Kind: Integer, Int64Val: 100},
			{Kind: Integer, Int64Val: 200},
		}},
	}}
	f := Font{V: Value{obj: v}}
	widths := f.Widths()
	if len(widths) != 2 || widths[0] != 100 || widths[1] != 200 {
		t.Errorf("Widths() mismatch: %v", widths)
	}
}

func TestPageContentOperators(t *testing.T) {
	// BT, ET, Tf, Tj already tested in TestPageContent.
	// Test: cm, gs, re, q, Q, T*, Tc, TD, Td, TJ, TL, Tm, Tr, Ts, Tw, g, rg, RG
	data := []byte(`
q
1 0 0 1 10 20 cm
BT
/F1 12 Tf
10 Tc
5 Tw
15 TL
2 Ts
1 Tr
[ (A) 100 (B) ] TJ
T*
10 10 Td
20 20 TD
(Text) Tj
ET
10 20 30 40 re f
0.5 g
1 0 0 rg
0 1 0 RG
Q
`)
	r := &Reader{f: bytes.NewReader(data)}

	// Mock Resource for gs
	res := Object{Kind: Dict, DictVal: map[string]Object{
		"ExtGState": {Kind: Dict, DictVal: map[string]Object{
			"GS1": {Kind: Dict, DictVal: map[string]Object{}},
		}},
	}}

	page := Object{Kind: Dict, DictVal: map[string]Object{
		"Resources": res,
		"Contents": {
			Kind:         Stream,
			DictVal:      map[string]Object{"Length": {Kind: Integer, Int64Val: int64(len(data))}},
			StreamOffset: 0,
		},
	}}
	p := Page{V: Value{r: r, obj: page}}
	content := p.Content()

	if len(content.Rect) != 1 {
		t.Errorf("expected 1 rect, got %d", len(content.Rect))
	}
	// Total text elements: 'A', 'B' (from TJ), 'Text' (from Tj)
	// Tj(Text) -> T, e, x, t
	if len(content.Text) < 3 {
		t.Errorf("expected at least 3 text elements, got %d", len(content.Text))
	}
}

func TestPagesSharedKidsArray(t *testing.T) {
	r := pageTreeReader(
		"<< /Type /Pages /Kids [2 0 R 3 0 R] >>",
		"<< /Type /Pages /Kids 4 0 R >>",
		"<< /Type /Pages /Kids 4 0 R >>",
		"[<< /Type /Page >> << /Type /Page >>]",
	)
	if got := len(slices.Collect(r.Pages())); got != 2 {
		t.Fatalf("shared array yielded %d pages, want 2", got)
	}
}

func TestPagesReferenceGeneration(t *testing.T) {
	for _, refs := range []string{"2 0 R 2 1 R", "2 1 R 2 0 R"} {
		r := pageTreeReader(
			"<< /Type /Pages /Kids ["+refs+"] >>",
			"<< /Type /Page >>",
		)
		for pass := 0; pass < 2; pass++ {
			pages := slices.Collect(r.Pages())
			if len(pages) != 1 || pages[0].V.ptr != (objptr{id: 2}) {
				t.Fatalf("refs %s pass %d: want only 2 0 R, got %d pages", refs, pass, len(pages))
			}
		}
	}
}

func TestPagesFromPDF(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString("%PDF-1.7\n")
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Count 3 /Kids [3 0 R 4 0 R 5 0 R] /MediaBox [0 0 100 100] /Resources << >> >>",
		"<< /Type /Pages /Parent 2 0 R /Count 1 /Kids [7 0 R] >>",
		"<< /Type /Pages /Parent 2 0 R /Count 1 /Kids [6 0 R] >>",
		"<< /Type /Page /Parent 2 0 R >>",
		"<< /Type /Page /Parent 4 0 R >>",
		"<< /Type /Page /Parent 3 0 R >>",
	}
	var offsets []int
	for i, obj := range objects {
		offsets = append(offsets, buf.Len())
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", i+1, obj)
	}
	start := buf.Len()
	buf.WriteString("xref\n0 8\n0000000000 65535 f \n")
	for _, offset := range offsets {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offset)
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size 8 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", start)
	r, err := NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	var got []uint32
	for page := range r.Pages() {
		got = append(got, page.V.GetPtr().GetID())
		if page.Resources().Kind() != Dict {
			t.Error("missing inherited resources")
		}
	}
	if !slices.Equal(got, []uint32{7, 6, 5}) {
		t.Fatalf("page order %v", got)
	}
	for i, id := range got {
		if r.Page(i+1).V.GetPtr().GetID() != id {
			t.Errorf("Page(%d) disagrees with Pages", i+1)
		}
	}
}

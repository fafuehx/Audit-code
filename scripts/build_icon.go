//go:build ignore

// build_icon.go converts a source square icon image (JPEG/PNG) into:
//   - assets/icon.png (512x512 transparent rounded-square master)
//   - web/public/icon.png (128x128 web/navbar/favicon icon)
//   - assets/icon.ico (multi-resolution Windows ICO: 256, 64, 48, 32, 16)
//   - cmd/auditcode-desktop/resource_windows_amd64.syso (Windows PE/COFF .rsrc
//     embedding RT_GROUP_ICON ID 3 for Wails v2 + File Explorer + DPI manifest)
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	_ "image/jpeg"
	"image/png"
	"math"
	"os"
	"path/filepath"
)

const (
	rtIcon      = 3
	rtGroupIcon = 14
	rtManifest  = 24
	langENUS    = 0x0409
	wailsIconID = 3 // Wails v2 internal/frontend/desktop/windows/winc/app.go AppIconID = 3
)

const appManifestXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.2.0.0" processorArchitecture="amd64" name="AuditCode.Desktop" type="win32"/>
  <description>Audit Code - Code Secret &amp; Sensitive Data Scanner</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: go run scripts/build_icon.go <source-image-path>")
		os.Exit(1)
	}

	srcFile, err := os.Open(os.Args[1])
	if err != nil {
		fatal("open source image: %v", err)
	}
	defer srcFile.Close()

	srcImg, _, err := image.Decode(srcFile)
	if err != nil {
		fatal("decode source image: %v", err)
	}

	// Tightly crop the obsidian tile from the generated image (removing outer pure-black margin)
	// and apply a crisp antialiased rounded-square alpha mask for clean Windows desktop transparency.
	cropped := cropIconTile(srcImg)
	master512 := resizeBilinear(cropped, 512, 512)
	applyRoundedMask(master512, 0.215)

	writePNG("assets/icon.png", master512)

	icon128 := resizeBilinear(cropped, 128, 128)
	applyRoundedMask(icon128, 0.215)
	writePNG("web/public/icon.png", icon128)

	sizes := []int{256, 64, 48, 32, 16}
	pngFrames := make([][]byte, len(sizes))
	for i, sz := range sizes {
		img := resizeBilinear(cropped, sz, sz)
		applyRoundedMask(img, 0.215)
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err != nil {
			fatal("encode %dx%d png: %v", sz, sz, err)
		}
		pngFrames[i] = buf.Bytes()
	}

	icoBytes := buildICO(sizes, pngFrames)
	mustWriteFile("assets/icon.ico", icoBytes)

	sysoBytes := buildWindowsAMD64Syso(sizes, pngFrames, []byte(appManifestXML))
	mustWriteFile("cmd/auditcode-desktop/resource_windows_amd64.syso", sysoBytes)

	fmt.Printf("Generated assets/icon.png, web/public/icon.png, assets/icon.ico (%d bytes), and cmd/auditcode-desktop/resource_windows_amd64.syso (%d bytes)\n",
		len(icoBytes), len(sysoBytes))
}

// cropIconTile finds the bounding box of the non-pitch-black rounded icon tile
// (pixels brighter than threshold) and returns a centered square crop around it.
func cropIconTile(src image.Image) *image.NRGBA {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	minX, minY := w, h
	maxX, maxY := 0, 0

	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			r, g, bl, _ := src.At(b.Min.X+x, b.Min.Y+y).RGBA()
			// Detect pixels above near-black background (r,g,b > ~14 out of 255)
			if (r>>8) > 14 || (g>>8) > 14 || (bl>>8) > 14 {
				if x < minX {
					minX = x
				}
				if y < minY {
					minY = y
				}
				if x > maxX {
					maxX = x
				}
				if y > maxY {
					maxY = y
				}
			}
		}
	}

	if maxX <= minX || maxY <= minY {
		minX, minY, maxX, maxY = 0, 0, w-1, h-1
	}

	// Make a clean square crop centered on the detected tile.
	boxW := maxX - minX + 1
	boxH := maxY - minY + 1
	side := boxW
	if boxH > side {
		side = boxH
	}
	cx := (minX + maxX) / 2
	cy := (minY + maxY) / 2
	startX := cx - side/2
	startY := cy - side/2
	if startX < 0 {
		startX = 0
	}
	if startY < 0 {
		startY = 0
	}
	if startX+side > w {
		side = w - startX
	}
	if startY+side > h {
		side = h - startY
	}

	out := image.NewNRGBA(image.Rect(0, 0, side, side))
	for y := 0; y < side; y++ {
		for x := 0; x < side; x++ {
			out.Set(x, y, color.NRGBAModel.Convert(src.At(b.Min.X+startX+x, b.Min.Y+startY+y)))
		}
	}
	return out
}

// resizeBilinear performs area-averaged downsampling for sharp icon edges at small sizes.
func resizeBilinear(src *image.NRGBA, dstW, dstH int) *image.NRGBA {
	sb := src.Bounds()
	srcW, srcH := sb.Dx(), sb.Dy()
	dst := image.NewNRGBA(image.Rect(0, 0, dstW, dstH))

	scaleX := float64(srcW) / float64(dstW)
	scaleY := float64(srcH) / float64(dstH)

	for y := 0; y < dstH; y++ {
		sy0 := float64(y) * scaleY
		sy1 := float64(y+1) * scaleY
		iy0 := int(math.Floor(sy0))
		iy1 := int(math.Ceil(sy1))
		if iy1 > srcH {
			iy1 = srcH
		}

		for x := 0; x < dstW; x++ {
			sx0 := float64(x) * scaleX
			sx1 := float64(x+1) * scaleX
			ix0 := int(math.Floor(sx0))
			ix1 := int(math.Ceil(sx1))
			if ix1 > srcW {
				ix1 = srcW
			}

			var sumR, sumG, sumB, sumA, totalW float64
			for iy := iy0; iy < iy1; iy++ {
				wy := math.Min(float64(iy+1), sy1) - math.Max(float64(iy), sy0)
				if wy <= 0 {
					continue
				}
				for ix := ix0; ix < ix1; ix++ {
					wx := math.Min(float64(ix+1), sx1) - math.Max(float64(ix), sx0)
					if wx <= 0 {
						continue
					}
					w := wx * wy
					off := src.PixOffset(ix, iy)
					a := float64(src.Pix[off+3]) / 255.0
					sumR += float64(src.Pix[off+0]) * a * w
					sumG += float64(src.Pix[off+1]) * a * w
					sumB += float64(src.Pix[off+2]) * a * w
					sumA += a * w
					totalW += w
				}
			}

			if totalW > 0 && sumA > 0 {
				outA := sumA / totalW
				r := clampU8(sumR / sumA)
				g := clampU8(sumG / sumA)
				bl := clampU8(sumB / sumA)
				a := clampU8(outA * 255.0)
				dst.SetNRGBA(x, y, color.NRGBA{R: r, G: g, B: bl, A: a})
			}
		}
	}
	return dst
}

// applyRoundedMask applies an antialiased rounded-square alpha mask using SDF distance.
func applyRoundedMask(img *image.NRGBA, radiusFrac float64) {
	b := img.Bounds()
	w, h := float64(b.Dx()), float64(b.Dy())
	halfW, halfH := w/2.0, h/2.0
	rad := math.Min(w, h) * radiusFrac
	// Slightly inset by 0.5px so outer rim stays clean.
	bx := halfW - rad - 0.5
	by := halfH - rad - 0.5

	for y := 0; y < b.Dy(); y++ {
		py := math.Abs(float64(y)+0.5-halfH) - by
		for x := 0; x < b.Dx(); x++ {
			px := math.Abs(float64(x)+0.5-halfW) - bx
			qx := math.Max(px, 0)
			qy := math.Max(py, 0)
			dist := math.Hypot(qx, qy) + math.Min(math.Max(px, py), 0) - rad
			// Smooth 1px antialias transition around boundary dist == 0
			alpha := clamp01(0.5 - dist)
			off := img.PixOffset(x, y)
			img.Pix[off+3] = clampU8(float64(img.Pix[off+3]) * alpha)
		}
	}
}

func buildICO(sizes []int, frames [][]byte) []byte {
	var buf bytes.Buffer
	// ICONDIR header (6 bytes)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))            // reserved
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))            // type = 1 (ICO)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(frames)))  // count

	dataOffset := uint32(6 + 16*len(frames))
	for i, sz := range sizes {
		dim := uint8(sz)
		if sz >= 256 {
			dim = 0 // 0 means 256px in ICO spec
		}
		buf.WriteByte(dim)                                                 // bWidth
		buf.WriteByte(dim)                                                 // bHeight
		buf.WriteByte(0)                                                   // bColorCount
		buf.WriteByte(0)                                                   // bReserved
		_ = binary.Write(&buf, binary.LittleEndian, uint16(1))             // wPlanes
		_ = binary.Write(&buf, binary.LittleEndian, uint16(32))            // wBitCount
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(frames[i]))) // dwBytesInRes
		_ = binary.Write(&buf, binary.LittleEndian, dataOffset)            // dwImageOffset
		dataOffset += uint32(len(frames[i]))
	}
	for _, f := range frames {
		buf.Write(f)
	}
	return buf.Bytes()
}

func buildGroupIconData(sizes []int, frames [][]byte) []byte {
	var buf bytes.Buffer
	// GRPICONDIR header (6 bytes)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(frames)))

	// GRPICONDIRENTRY (14 bytes each)
	for i, sz := range sizes {
		dim := uint8(sz)
		if sz >= 256 {
			dim = 0
		}
		buf.WriteByte(dim)
		buf.WriteByte(dim)
		buf.WriteByte(0)
		buf.WriteByte(0)
		_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(32))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(frames[i])))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(i+1)) // nID matches RT_ICON ID 1..N
	}
	return buf.Bytes()
}

type resItem struct {
	id   uint32
	data []byte
}

type resTypeGroup struct {
	typeID uint32
	items  []resItem
}

// buildWindowsAMD64Syso constructs a spec-compliant Windows AMD64 COFF object (.syso)
// containing a single `.rsrc` section with RT_ICON, RT_GROUP_ICON (ID 3), and RT_MANIFEST (ID 1).
func buildWindowsAMD64Syso(sizes []int, pngFrames [][]byte, manifest []byte) []byte {
	iconItems := make([]resItem, len(pngFrames))
	for i, frame := range pngFrames {
		iconItems[i] = resItem{id: uint32(i + 1), data: frame}
	}
	// Resource types MUST be sorted in ascending ID order (3, 14, 24).
	groups := []resTypeGroup{
		{typeID: rtIcon, items: iconItems},
		{typeID: rtGroupIcon, items: []resItem{{id: wailsIconID, data: buildGroupIconData(sizes, pngFrames)}}},
		{typeID: rtManifest, items: []resItem{{id: 1, data: manifest}}},
	}

	rsrc, relocs := buildRsrcSection(groups)

	const (
		coffHdrSize = 20
		secHdrSize  = 40
		rawOffset   = coffHdrSize + secHdrSize
	)
	relocOffset := uint32(rawOffset + len(rsrc))
	symOffset := relocOffset + uint32(len(relocs)*10)

	var out bytes.Buffer
	// 1. IMAGE_FILE_HEADER (20 bytes)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0x8664)) // Machine: AMD64
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))      // NumberOfSections
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))      // TimeDateStamp
	_ = binary.Write(&out, binary.LittleEndian, symOffset)      // PointerToSymbolTable
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))      // NumberOfSymbols
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))      // SizeOfOptionalHeader
	_ = binary.Write(&out, binary.LittleEndian, uint16(0x0004)) // Characteristics: LINE_NUMS_STRIPPED

	// 2. IMAGE_SECTION_HEADER (40 bytes)
	out.Write([]byte{'.', 'r', 's', 'r', 'c', 0, 0, 0})         // Name
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))      // VirtualSize
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))      // VirtualAddress
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(rsrc)))
	_ = binary.Write(&out, binary.LittleEndian, uint32(rawOffset))
	_ = binary.Write(&out, binary.LittleEndian, relocOffset)
	_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // PointerToLinenumbers
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(relocs)))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))          // NumberOfLinenumbers
	_ = binary.Write(&out, binary.LittleEndian, uint32(0x40000040)) // INITIALIZED_DATA | MEM_READ

	// 3. Raw `.rsrc` bytes
	out.Write(rsrc)

	// 4. Relocations (10 bytes each): IMAGE_REL_AMD64_ADDR32NB (0x0003) against symbol 0 (.rsrc)
	for _, rvaFieldOff := range relocs {
		_ = binary.Write(&out, binary.LittleEndian, rvaFieldOff) // VirtualAddress
		_ = binary.Write(&out, binary.LittleEndian, uint32(0))   // SymbolTableIndex (.rsrc)
		_ = binary.Write(&out, binary.LittleEndian, uint16(0x0003))
	}

	// 5. Symbol Table (1 symbol = 18 bytes): `.rsrc`
	out.Write([]byte{'.', 'r', 's', 'r', 'c', 0, 0, 0})
	_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // Value
	_ = binary.Write(&out, binary.LittleEndian, int16(1))  // SectionNumber (1-based)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0)) // Type
	out.WriteByte(3)                                       // StorageClass: IMAGE_SYM_CLASS_STATIC
	out.WriteByte(0)                                       // NumberOfAuxSymbols

	// 6. Empty String Table (4 bytes length field = 4)
	_ = binary.Write(&out, binary.LittleEndian, uint32(4))

	return out.Bytes()
}

func buildRsrcSection(groups []resTypeGroup) ([]byte, []uint32) {
	// Layout of .rsrc:
	//   [Root Dir (Level 1: Types)]
	//   [Level 2 Dirs (Names/IDs for each Type)]
	//   [Level 3 Dirs (Languages for each Item)]
	//   [IMAGE_RESOURCE_DATA_ENTRY for each Item]
	//   [Aligned raw payload bytes for each Item]
	const (
		dirHdrSize   = 16
		dirEntrySize = 8
		dataEntSize  = 16
		subdirFlag   = uint32(0x80000000)
	)

	totalItems := 0
	for _, g := range groups {
		totalItems += len(g.items)
	}

	rootSize := dirHdrSize + len(groups)*dirEntrySize
	lvl2Offsets := make([]uint32, len(groups))
	cursor := uint32(rootSize)
	for i, g := range groups {
		lvl2Offsets[i] = cursor
		cursor += uint32(dirHdrSize + len(g.items)*dirEntrySize)
	}

	lvl3Offsets := make([]uint32, totalItems)
	for i := 0; i < totalItems; i++ {
		lvl3Offsets[i] = cursor
		cursor += uint32(dirHdrSize + 1*dirEntrySize)
	}

	dataEntryOffsets := make([]uint32, totalItems)
	for i := 0; i < totalItems; i++ {
		dataEntryOffsets[i] = cursor
		cursor += dataEntSize
	}

	// Align start of payload area to 4 bytes.
	cursor = align4(cursor)

	payloadOffsets := make([]uint32, totalItems)
	idx := 0
	for _, g := range groups {
		for _, item := range g.items {
			payloadOffsets[idx] = cursor
			cursor = align4(cursor + uint32(len(item.data)))
			idx++
		}
	}

	var buf bytes.Buffer
	writeDirHdr := func(numIDs int) {
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0))       // Characteristics
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0))       // TimeDateStamp
		_ = binary.Write(&buf, binary.LittleEndian, uint16(0))       // MajorVersion
		_ = binary.Write(&buf, binary.LittleEndian, uint16(0))       // MinorVersion
		_ = binary.Write(&buf, binary.LittleEndian, uint16(0))       // NumberOfNamedEntries
		_ = binary.Write(&buf, binary.LittleEndian, uint16(numIDs))  // NumberOfIdEntries
	}
	writeDirEnt := func(id, offset uint32) {
		_ = binary.Write(&buf, binary.LittleEndian, id)
		_ = binary.Write(&buf, binary.LittleEndian, offset)
	}

	// Level 1: Root directory (Types)
	writeDirHdr(len(groups))
	for i, g := range groups {
		writeDirEnt(g.typeID, subdirFlag|lvl2Offsets[i])
	}

	// Level 2: Name/ID directories
	itemIdx := 0
	for _, g := range groups {
		writeDirHdr(len(g.items))
		for _, item := range g.items {
			writeDirEnt(item.id, subdirFlag|lvl3Offsets[itemIdx])
			itemIdx++
		}
	}

	// Level 3: Language directories
	for i := 0; i < totalItems; i++ {
		writeDirHdr(1)
		writeDirEnt(langENUS, dataEntryOffsets[i])
	}

	// IMAGE_RESOURCE_DATA_ENTRY array + relocation offsets
	relocs := make([]uint32, 0, totalItems)
	itemIdx = 0
	for _, g := range groups {
		for _, item := range g.items {
			relocs = append(relocs, uint32(buf.Len())) // Offset of OffsetToData uint32 inside .rsrc
			_ = binary.Write(&buf, binary.LittleEndian, payloadOffsets[itemIdx])
			_ = binary.Write(&buf, binary.LittleEndian, uint32(len(item.data)))
			_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // CodePage
			_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // Reserved
			itemIdx++
		}
	}

	// Raw payload bytes aligned to 4 bytes
	padTo := func(target uint32) {
		for uint32(buf.Len()) < target {
			buf.WriteByte(0)
		}
	}
	itemIdx = 0
	for _, g := range groups {
		for _, item := range g.items {
			padTo(payloadOffsets[itemIdx])
			buf.Write(item.data)
			itemIdx++
		}
	}
	padTo(align4(uint32(buf.Len())))

	return buf.Bytes(), relocs
}

func align4(v uint32) uint32 {
	return (v + 3) &^ 3
}

func writePNG(path string, img image.Image) {
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		fatal("encode png %s: %v", path, err)
	}
	mustWriteFile(path, buf.Bytes())
}

func mustWriteFile(path string, data []byte) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		fatal("mkdir for %s: %v", path, err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		fatal("write %s: %v", path, err)
	}
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func clampU8(v float64) uint8 {
	if v <= 0 {
		return 0
	}
	if v >= 255 {
		return 255
	}
	return uint8(math.Round(v))
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

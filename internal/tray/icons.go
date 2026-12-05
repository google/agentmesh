// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package tray

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math"
	"sync"
)

// VisualState classifies the gateway's active mode for tray icon tinting.
type VisualState int

const (
	StateStopped VisualState = iota
	StateMesh
	StateBoth
	StatePublic
	StateOffline
)

var (
	iconCacheMu sync.Mutex
	iconCache   = map[string][]byte{}
)

// IconBytes returns a crisp 32x32 status badge icon encoded as ICO for Windows
// and PNG for macOS and Linux. Results are cached per (state, goos).
func IconBytes(state VisualState, goos string) []byte {
	format := "png"
	if goos == "windows" {
		format = "ico"
	}
	key := fmtIconKey(state, format)

	iconCacheMu.Lock()
	if cached, ok := iconCache[key]; ok {
		iconCacheMu.Unlock()
		return cached
	}
	iconCacheMu.Unlock()

	pngBytes := renderBadgePNG(state)
	out := pngBytes
	if format == "ico" {
		out = wrapPNGAsICO(pngBytes, 32, 32)
	}

	iconCacheMu.Lock()
	iconCache[key] = out
	iconCacheMu.Unlock()
	return out
}

func fmtIconKey(state VisualState, format string) string {
	return format + ":" + string(rune('0'+int(state)))
}

func badgeFillColor(state VisualState) color.NRGBA {
	switch state {
	case StateMesh:
		return color.NRGBA{R: 0x10, G: 0xB9, B: 0x81, A: 0xFF} // Emerald
	case StateBoth:
		return color.NRGBA{R: 0x63, G: 0x66, B: 0xF1, A: 0xFF} // Indigo
	case StatePublic:
		return color.NRGBA{R: 0x0E, G: 0xA5, B: 0xE9, A: 0xFF} // Sky blue
	case StateOffline:
		return color.NRGBA{R: 0xF5, G: 0x9E, B: 0x0B, A: 0xFF} // Amber
	default:
		return color.NRGBA{R: 0x64, G: 0x74, B: 0x8B, A: 0xFF} // Slate
	}
}

// renderBadgePNG draws a 32x32 anti-aliased circular badge with an inner
// 3-node mesh triangle glyph so mode status is legible at 16-32px.
func renderBadgePNG(state VisualState) []byte {
	const size = 32
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	fill := badgeFillColor(state)
	fg := color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}

	cx, cy := 15.5, 15.5
	radius := 14.0

	// 1. Filled circular badge with smooth edge antialiasing.
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			d := math.Hypot(float64(x)-cx, float64(y)-cy)
			if d <= radius-0.75 {
				img.SetNRGBA(x, y, fill)
			} else if d < radius+0.75 {
				alpha := uint8(math.Round((radius + 0.75 - d) / 1.5 * 255))
				img.SetNRGBA(x, y, color.NRGBA{R: fill.R, G: fill.G, B: fill.B, A: alpha})
			}
		}
	}

	// 2. Three mesh peer vertices connected in a clean equilateral triangle.
	nodes := [3][2]float64{
		{15.5, 8.5},
		{9.5, 19.8},
		{21.5, 19.8},
	}
	edges := [3][2]int{{0, 1}, {1, 2}, {2, 0}}

	// Draw connecting edges.
	for _, e := range edges {
		ax, ay := nodes[e[0]][0], nodes[e[0]][1]
		bx, by := nodes[e[1]][0], nodes[e[1]][1]
		for y := 0; y < size; y++ {
			for x := 0; x < size; x++ {
				if distToSegment(float64(x), float64(y), ax, ay, bx, by) <= 1.05 {
					blendPixel(img, x, y, fg, 0.85)
				}
			}
		}
	}

	// Draw peer dots.
	for _, p := range nodes {
		for y := 0; y < size; y++ {
			for x := 0; x < size; x++ {
				d := math.Hypot(float64(x)-p[0], float64(y)-p[1])
				if d <= 2.4 {
					blendPixel(img, x, y, fg, 1.0)
				} else if d < 3.2 {
					blendPixel(img, x, y, fg, (3.2-d)/0.8)
				}
			}
		}
	}

	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

func distToSegment(px, py, ax, ay, bx, by float64) float64 {
	dx, dy := bx-ax, by-ay
	l2 := dx*dx + dy*dy
	if l2 == 0 {
		return math.Hypot(px-ax, py-ay)
	}
	t := ((px-ax)*dx + (py-ay)*dy) / l2
	if t < 0 {
		t = 0
	} else if t > 1 {
		t = 1
	}
	return math.Hypot(px-(ax+t*dx), py-(ay+t*dy))
}

func blendPixel(img *image.NRGBA, x, y int, src color.NRGBA, factor float64) {
	if factor <= 0 {
		return
	}
	if factor > 1 {
		factor = 1
	}
	dst := img.NRGBAAt(x, y)
	if dst.A == 0 {
		return
	}
	inv := 1.0 - factor
	img.SetNRGBA(x, y, color.NRGBA{
		R: uint8(math.Round(float64(src.R)*factor + float64(dst.R)*inv)),
		G: uint8(math.Round(float64(src.G)*factor + float64(dst.G)*inv)),
		B: uint8(math.Round(float64(src.B)*factor + float64(dst.B)*inv)),
		A: dst.A,
	})
}

// wrapPNGAsICO wraps a PNG image inside a valid single-entry Windows ICO
// container (supported natively by Windows Vista and later).
func wrapPNGAsICO(pngData []byte, width, height uint8) []byte {
	var buf bytes.Buffer
	// ICONDIR header (6 bytes): reserved=0, type=1 (ICO), count=1
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	// ICONDIRENTRY (16 bytes)
	buf.WriteByte(width)
	buf.WriteByte(height)
	buf.WriteByte(0)                                                  // color palette
	buf.WriteByte(0)                                                  // reserved
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))            // color planes
	_ = binary.Write(&buf, binary.LittleEndian, uint16(32))           // bits per pixel
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(pngData))) // image byte length
	_ = binary.Write(&buf, binary.LittleEndian, uint32(6+16))         // offset to PNG payload
	buf.Write(pngData)
	return buf.Bytes()
}

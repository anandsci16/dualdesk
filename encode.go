package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/jpeg"
	"image/png"
	"runtime"
	"sync"
	"time"
)

const tile = 64

// encoder sends only the 64px tiles that changed: JPEG while things move,
// then lossless PNG once a tile has settled, so text ends up pixel-perfect.
type encoder struct {
	w, h, tw, th int
	prev         []byte
	fresh        bool
	lossy        []bool
	changed      []time.Time
	q            int
}

type rect struct{ x, y, w, h int } // in tiles

func (e *encoder) reset(w, h int) {
	e.w, e.h = w, h
	e.tw, e.th = (w+tile-1)/tile, (h+tile-1)/tile
	e.prev = make([]byte, w*h*4)
	e.fresh = true
	e.lossy = make([]bool, e.tw*e.th)
	e.changed = make([]time.Time, e.tw*e.th)
	if e.q == 0 {
		e.q = 80
	}
}

func (e *encoder) tileEqual(pix []byte, tx, ty int) bool {
	x0, y0 := tx*tile, ty*tile
	n := (min(e.w, x0+tile) - x0) * 4
	for y := y0; y < min(e.h, y0+tile); y++ {
		o := (y*e.w + x0) * 4
		if !bytes.Equal(pix[o:o+n], e.prev[o:o+n]) {
			return false
		}
	}
	return true
}

// merge groups marked tiles into rectangles of at most 16x2 tiles.
func (e *encoder) merge(mark []bool) []rect {
	var out []rect
	open := map[[2]int]int{}
	for y := 0; y < e.th; y++ {
		now := map[[2]int]int{}
		for x := 0; x < e.tw; {
			if !mark[y*e.tw+x] {
				x++
				continue
			}
			x0 := x
			for x < e.tw && mark[y*e.tw+x] && x-x0 < 16 {
				x++
			}
			k := [2]int{x0, x}
			if i, ok := open[k]; ok && out[i].h < 2 {
				out[i].h++
				now[k] = i
			} else {
				out = append(out, rect{x0, y, x - x0, 1})
				now[k] = len(out) - 1
			}
		}
		open = now
	}
	return out
}

var (
	pngBufs pngPool
	encSem  = make(chan struct{}, max(2, runtime.NumCPU()-1))
)

type pngPool struct{ p sync.Pool }

func (p *pngPool) Get() *png.EncoderBuffer  { b, _ := p.p.Get().(*png.EncoderBuffer); return b }
func (p *pngPool) Put(b *png.EncoderBuffer) { p.p.Put(b) }

// encode returns nil when there is nothing to send.
func (e *encoder) encode(pix []byte, id uint32, mode string, ackMs float64, inflight int) (msg []byte, moved bool) {
	if len(pix) < e.w*e.h*4 {
		return nil, false
	}
	now := time.Now()
	mark := make([]bool, e.tw*e.th)
	n := 0
	var mm sync.Mutex
	var wg sync.WaitGroup
	for ty := 0; ty < e.th; ty += 4 {
		wg.Go(func() {
			c := 0
			for y := ty; y < min(e.th, ty+4); y++ {
				for x := 0; x < e.tw; x++ {
					if e.fresh || !e.tileEqual(pix, x, y) {
						mark[y*e.tw+x] = true
						c++
					}
				}
			}
			mm.Lock()
			n += c
			mm.Unlock()
		})
	}
	wg.Wait()
	e.fresh = false
	moved = n > 0
	sharpen := make([]bool, e.tw*e.th) // tiles going out lossless in this picture
	if n > 0 {
		direct := n <= 6 && mode != "fast" // typing and small changes go out perfect at once
		for i, m := range mark {
			if m {
				e.lossy[i], sharpen[i] = !direct, direct
				e.changed[i] = now
			}
		}
	}
	// Settled areas get sharpened even while something else is still moving.
	wait, budget := 350*time.Millisecond, 0
	if mode == "fast" {
		wait = 1500 * time.Millisecond
	}
	if inflight == 0 {
		budget = 96
		if moved {
			budget = 16
		}
	}
	for i := range mark {
		if budget > 0 && !mark[i] && e.lossy[i] && now.Sub(e.changed[i]) > wait {
			sharpen[i], e.lossy[i] = true, false
			budget--
			n++
		}
	}
	for i := range mark {
		if sharpen[i] {
			mark[i] = false
		}
	}
	if n == 0 {
		return nil, moved
	}
	if ackMs > 160 {
		e.q = max(40, e.q-6)
	} else if ackMs < 90 {
		e.q = min(85, e.q+3)
	}
	q := e.q
	switch mode {
	case "sharp":
		q = 93
	case "fast":
		q = min(q, 50)
	}
	rs := e.merge(mark)
	fast := len(rs)
	rs = append(rs, e.merge(sharpen)...)
	parts := make([][]byte, len(rs))
	for i, r := range rs {
		wg.Go(func() {
			encSem <- struct{}{}
			parts[i] = e.encodeRect(pix, r, i >= fast, q)
			<-encSem
		})
	}
	wg.Wait()
	msg = binary.BigEndian.AppendUint32(nil, id)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(rs)))
	for i, r := range rs {
		msg = binary.BigEndian.AppendUint16(msg, uint16(r.x*tile))
		msg = binary.BigEndian.AppendUint16(msg, uint16(r.y*tile))
		msg = append(msg, byte(b2i(i >= fast)))
		msg = binary.BigEndian.AppendUint32(msg, uint32(len(parts[i])))
		msg = append(msg, parts[i]...)
	}
	return msg, moved
}

func (e *encoder) encodeRect(pix []byte, r rect, lossless bool, q int) []byte {
	x0, y0 := r.x*tile, r.y*tile
	w, h := min(e.w-x0, r.w*tile), min(e.h-y0, r.h*tile)
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		o := ((y0+y)*e.w + x0) * 4
		src := pix[o : o+w*4]
		copy(e.prev[o:o+w*4], src)
		dst := img.Pix[y*img.Stride : y*img.Stride+w*4]
		for i := 0; i+3 < len(src) && i+3 < len(dst); i += 4 { // BGRX -> RGBA
			dst[i], dst[i+1], dst[i+2], dst[i+3] = src[i+2], src[i+1], src[i], 255
		}
	}
	var b bytes.Buffer
	if lossless {
		enc := png.Encoder{CompressionLevel: png.BestSpeed, BufferPool: &pngBufs}
		enc.Encode(&b, img)
	} else {
		jpeg.Encode(&b, img, &jpeg.Options{Quality: q})
	}
	return b.Bytes()
}

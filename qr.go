package main

import "errors"

// qrCode draws a version 5, error-level M QR code (37x37, up to 84 bytes).
func qrCode(text string) ([]string, error) {
	const n, dataLen, ecLen = 37, 86, 24
	if len(text) > dataLen-2 {
		return nil, errors.New("text too long")
	}
	var bits []byte
	put := func(v, c int) {
		for i := c - 1; i >= 0; i-- {
			bits = append(bits, byte(v>>i&1))
		}
	}
	put(4, 4)
	put(len(text), 8)
	for i := range len(text) {
		put(int(text[i]), 8)
	}
	put(0, min(4, dataLen*8-len(bits)))
	for len(bits)%8 != 0 {
		bits = append(bits, 0)
	}
	for p := 0xEC; len(bits) < dataLen*8; p ^= 0xEC ^ 0x11 {
		put(p, 8)
	}
	data := make([]byte, dataLen)
	for i, b := range bits {
		data[i/8] |= b << (7 - i%8)
	}
	// Reed-Solomon over GF(256), polynomial 0x11D
	var exp [512]byte
	var log [256]int
	for i, x := 0, 1; i < 255; i++ {
		exp[i], exp[i+255], log[x] = byte(x), byte(x), i
		if x <<= 1; x > 255 {
			x ^= 0x11D
		}
	}
	mul := func(a, b byte) byte {
		if a == 0 || b == 0 {
			return 0
		}
		return exp[log[a]+log[b]]
	}
	gen := []byte{1}
	for i := range ecLen {
		next := make([]byte, len(gen)+1)
		for j, g := range gen {
			next[j] ^= g
			next[j+1] ^= mul(g, exp[i])
		}
		gen = next
	}
	blocks := [][]byte{data[:43], data[43:]}
	ecs := make([][]byte, 2)
	for k, b := range blocks {
		r := make([]byte, len(b)+ecLen)
		copy(r, b)
		for i := range b {
			f := r[i]
			for j, g := range gen {
				r[i+j] ^= mul(g, f)
			}
		}
		ecs[k] = r[len(b):]
	}
	var cw []byte
	for i := range 43 {
		cw = append(cw, blocks[0][i], blocks[1][i])
	}
	for i := range ecLen {
		cw = append(cw, ecs[0][i], ecs[1][i])
	}

	var m, fixed [n][n]bool
	set := func(y, x int, v bool) {
		if y >= 0 && x >= 0 && y < n && x < n {
			m[y][x], fixed[y][x] = v, true
		}
	}
	for i := range n {
		set(6, i, i%2 == 0)
		set(i, 6, i%2 == 0)
	}
	for _, c := range [][2]int{{3, 3}, {3, n - 4}, {n - 4, 3}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				d := max(abs(dy), abs(dx))
				set(c[0]+dy, c[1]+dx, d != 2 && d != 4)
			}
		}
	}
	for dy := -2; dy <= 2; dy++ {
		for dx := -2; dx <= 2; dx++ {
			set(30+dy, 30+dx, max(abs(dy), abs(dx)) != 1)
		}
	}
	format := func(mask int) {
		d := mask // level M = 00
		r := d << 10
		for i := 14; i >= 10; i-- {
			if r>>i&1 == 1 {
				r ^= 0x537 << (i - 10)
			}
		}
		f := (d<<10 | r) ^ 0x5412
		b := func(i int) bool { return f>>i&1 == 1 }
		for i := 0; i <= 5; i++ {
			set(i, 8, b(i))
		}
		set(7, 8, b(6))
		set(8, 8, b(7))
		set(8, 7, b(8))
		for i := 9; i < 15; i++ {
			set(8, 14-i, b(i))
		}
		for i := range 8 {
			set(8, n-1-i, b(i))
		}
		for i := 8; i < 15; i++ {
			set(n-15+i, 8, b(i))
		}
		set(n-8, 8, true)
	}
	format(0)
	i := 0
	for right := n - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for v := range n {
			y := v
			if (right+1)&2 == 0 {
				y = n - 1 - v
			}
			for x := right; x > right-2; x-- {
				if !fixed[y][x] {
					if i < len(cw)*8 {
						m[y][x] = cw[i/8]>>(7-i%8)&1 == 1
					}
					i++
				}
			}
		}
	}
	masks := []func(y, x int) bool{
		func(y, x int) bool { return (y+x)%2 == 0 }, func(y, x int) bool { return y%2 == 0 },
		func(y, x int) bool { return x%3 == 0 }, func(y, x int) bool { return (y+x)%3 == 0 },
		func(y, x int) bool { return (y/2+x/3)%2 == 0 }, func(y, x int) bool { return y*x%2+y*x%3 == 0 },
		func(y, x int) bool { return (y*x%2+y*x%3)%2 == 0 }, func(y, x int) bool { return ((y+x)%2+y*x%3)%2 == 0 },
	}
	base, best, bestScore := m, m, 1<<30
	for k, f := range masks {
		m = base
		for y := range n {
			for x := range n {
				if !fixed[y][x] && f(y, x) {
					m[y][x] = !m[y][x]
				}
			}
		}
		format(k)
		score, dark := 0, 0
		for y := range n {
			rh, rv := 0, 0
			for x := range n {
				if m[y][x] {
					dark++
				}
				if x > 0 && m[y][x] == m[y][x-1] {
					rh++
				} else {
					rh = 1
				}
				if x > 0 && m[x][y] == m[x-1][y] {
					rv++
				} else {
					rv = 1
				}
				for _, r := range []int{rh, rv} {
					if r == 5 {
						score += 3
					} else if r > 5 {
						score++
					}
				}
				if x > 0 && y > 0 && m[y][x] == m[y-1][x] && m[y][x] == m[y][x-1] && m[y][x] == m[y-1][x-1] {
					score += 3
				}
			}
		}
		score += abs(dark*20-n*n*10) / (n * n) * 10
		if score < bestScore {
			best, bestScore = m, score
		}
	}
	out := make([]string, n)
	for y := range n {
		b := make([]byte, n)
		for x := range n {
			b[x] = byte('0' + b2i(best[y][x]))
		}
		out[y] = string(b)
	}
	return out, nil
}

package mongoscan

import (
	"encoding/binary"
	"errors"
	"math"
)

// Minimal BSON: enough to build commands and read hello/listDatabases.

type kv struct {
	k string
	v any
}

func encodeDoc(fields ...kv) []byte {
	var b []byte
	for _, f := range fields {
		switch v := f.v.(type) {
		case int32:
			b = append(b, 0x10)
			b = append(append(b, f.k...), 0)
			b = binary.LittleEndian.AppendUint32(b, uint32(v))
		case string:
			b = append(b, 0x02)
			b = append(append(b, f.k...), 0)
			b = binary.LittleEndian.AppendUint32(b, uint32(len(v)+1))
			b = append(append(b, v...), 0)
		case bool:
			b = append(b, 0x08)
			b = append(append(b, f.k...), 0)
			if v {
				b = append(b, 1)
			} else {
				b = append(b, 0)
			}
		}
	}
	out := binary.LittleEndian.AppendUint32(nil, uint32(len(b)+5))
	return append(append(out, b...), 0)
}

var errBSON = errors.New("malformed BSON")

func cstring(b []byte) (string, []byte, error) {
	for i, c := range b {
		if c == 0 {
			return string(b[:i]), b[i+1:], nil
		}
	}
	return "", nil, errBSON
}

// decodeDoc returns a document as a map; nested documents become
// map[string]any, arrays []any, numbers float64/int32/int64.
func decodeDoc(b []byte) (map[string]any, int, error) {
	if len(b) < 5 {
		return nil, 0, errBSON
	}
	n := int(binary.LittleEndian.Uint32(b))
	if n < 5 || n > len(b) {
		return nil, 0, errBSON
	}
	body := b[4 : n-1]
	out := map[string]any{}
	for len(body) > 0 {
		t := body[0]
		key, rest, err := cstring(body[1:])
		if err != nil {
			return nil, 0, err
		}
		body = rest
		need := func(k int) error {
			if len(body) < k {
				return errBSON
			}
			return nil
		}
		switch t {
		case 0x01: // double
			if err := need(8); err != nil {
				return nil, 0, err
			}
			out[key] = math.Float64frombits(binary.LittleEndian.Uint64(body))
			body = body[8:]
		case 0x02, 0x0D, 0x0E: // string, JS code, symbol
			if err := need(4); err != nil {
				return nil, 0, err
			}
			l := int(binary.LittleEndian.Uint32(body))
			if l < 1 || len(body) < 4+l {
				return nil, 0, errBSON
			}
			out[key] = string(body[4 : 4+l-1])
			body = body[4+l:]
		case 0x03, 0x04: // document, array
			d, m, err := decodeDoc(body)
			if err != nil {
				return nil, 0, err
			}
			if t == 0x04 {
				var arr []any
				for i := 0; ; i++ {
					v, ok := d[itoa(i)]
					if !ok {
						break
					}
					arr = append(arr, v)
				}
				out[key] = arr
			} else {
				out[key] = d
			}
			body = body[m:]
		case 0x05: // binary
			if err := need(5); err != nil {
				return nil, 0, err
			}
			l := int(binary.LittleEndian.Uint32(body))
			if len(body) < 5+l {
				return nil, 0, errBSON
			}
			body = body[5+l:]
		case 0x07: // ObjectId
			if err := need(12); err != nil {
				return nil, 0, err
			}
			body = body[12:]
		case 0x08: // bool
			if err := need(1); err != nil {
				return nil, 0, err
			}
			out[key] = body[0] != 0
			body = body[1:]
		case 0x09, 0x11, 0x12: // datetime, timestamp, int64
			if err := need(8); err != nil {
				return nil, 0, err
			}
			out[key] = int64(binary.LittleEndian.Uint64(body))
			body = body[8:]
		case 0x0A, 0x06, 0xFF, 0x7F: // null, undefined, min/max key
		case 0x10: // int32
			if err := need(4); err != nil {
				return nil, 0, err
			}
			out[key] = int32(binary.LittleEndian.Uint32(body))
			body = body[4:]
		case 0x13: // decimal128
			if err := need(16); err != nil {
				return nil, 0, err
			}
			body = body[16:]
		default:
			return nil, 0, errBSON // regex, DBPointer, code-with-scope: not expected here
		}
	}
	return out, n, nil
}

func itoa(i int) string {
	if i < 10 {
		return string(rune('0' + i))
	}
	return itoa(i/10) + string(rune('0'+i%10))
}

func num(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int32:
		return float64(x), true
	case int64:
		return float64(x), true
	}
	return 0, false
}

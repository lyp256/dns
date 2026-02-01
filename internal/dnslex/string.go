package dnslex

import "strconv"

func stringToDirective(token string) (uint8, bool) {
	if len(token) < 4 || token[0] != '$' {
		return 0, false
	}

	switch len(token) {
	case 4: // $TTL
		if (token[1]|0x20 == 't') && (token[2]|0x20 == 't') && (token[3]|0x20 == 'l') {
			return DirTTL, true
		}

	case 7: // $ORIGIN
		if (token[1]|0x20 == 'o') && (token[2]|0x20 == 'r') && (token[3]|0x20 == 'i') &&
			(token[4]|0x20 == 'g') && (token[5]|0x20 == 'i') && (token[6]|0x20 == 'n') {
			return DirOrigin, true
		}

	case 8: // $INCLUDE
		if (token[1]|0x20 == 'i') && (token[2]|0x20 == 'n') && (token[3]|0x20 == 'c') &&
			(token[4]|0x20 == 'l') && (token[5]|0x20 == 'u') && (token[6]|0x20 == 'd') && (token[7]|0x20 == 'e') {
			return DirInclude, true
		}

	case 9: // $GENERATE
		if (token[1]|0x20 == 'g') && (token[2]|0x20 == 'e') && (token[3]|0x20 == 'n') &&
			(token[4]|0x20 == 'e') && (token[5]|0x20 == 'r') && (token[6]|0x20 == 'a') && (token[7]|0x20 == 't') && (token[8]|0x20 == 'e') {
			return DirGenerate, true
		}
	}

	return 0, false
}

// stringHasPrefixTYPE returns true if the token begins with TYPE or type, and if so parses the type code.
func stringHasPrefixTYPE(token string) bool {
	if len(token) < 4 {
		return false
	}
	if token[0]|0x20 != 't' {
		return false
	}
	if token[1]|0x20 != 'y' {
		return false
	}
	if token[2]|0x20 != 'p' {
		return false
	}
	if token[3]|0x20 != 'e' {
		return false
	}
	return true
}

func stringTYPEToType(token string) (uint16, bool) {
	typ, err := strconv.ParseUint(token[4:], 10, 16)
	return uint16(typ), err != nil
}

// stringHasPrefixCLASS returns true if the token begins with CLASS or class, and if so parses the type code.
func stringHasPrefixCLASS(token string) bool {
	if len(token) < 5 {
		return false
	}
	if token[0]|0x20 != 'c' {
		return false
	}
	if token[1]|0x20 != 'l' {
		return false
	}
	if token[2]|0x20 != 'a' {
		return false
	}
	if token[3]|0x20 != 's' {
		return false
	}
	if token[4]|0x20 != 's' {
		return false
	}
	return true
}

func stringCLASSToClass(token string) (uint16, bool) {
	class, err := strconv.ParseUint(token[5:], 10, 16)
	return uint16(class), err != nil
}

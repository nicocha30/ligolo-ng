// Ligolo-ng
// Copyright (C) 2025 Nicolas Chatelain (nicocha30)

// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.

// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package tlsutils

import "crypto/tls"

// PostQuantumCurvePreferences returns the key-exchange preference list used by
// Ligolo-ng. It prioritizes the X25519MLKEM768 hybrid key exchange, which
// combines classical X25519 with the ML-KEM-768 (FIPS 203) post-quantum KEM to
// protect sessions against "harvest now, decrypt later" attacks. Classical
// curves are kept as fallback so that peers that do not support the hybrid
// scheme can still negotiate a connection.
//
// The NIST P-256 curve is intentionally excluded: only curves offering a
// 384-bit (or stronger) security margin are kept as classical fallback.
// X25519 is retained because it is the classical component of the
// X25519MLKEM768 hybrid, which would otherwise not be negotiable.
//
// The hybrid key exchange is only negotiated for TLS 1.3 connections; for older
// TLS versions the ML-KEM entry is ignored and a classical curve is used.
func PostQuantumCurvePreferences() []tls.CurveID {
	return []tls.CurveID{
		tls.X25519MLKEM768,
		tls.X25519,
		tls.CurveP384,
		tls.CurveP521,
	}
}

// EnablePostQuantum configures the given tls.Config to prefer the post-quantum
// hybrid key exchange (X25519MLKEM768). It is safe to call on both client and
// server configurations and is a no-op on a nil config.
func EnablePostQuantum(config *tls.Config) {
	if config == nil {
		return
	}
	config.CurvePreferences = PostQuantumCurvePreferences()
}

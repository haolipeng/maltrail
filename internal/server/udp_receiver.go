package server

import (
	"fmt"
	"log"
	"net"
)

// StartUDPReceiver starts the UDP log receiver.
func (s *Server) StartUDPReceiver() error {
	if s.config.UDPPort <= 0 {
		return fmt.Errorf("invalid UDP port: %d", s.config.UDPPort)
	}

	// Create UDP address
	addr := &net.UDPAddr{
		IP:   net.ParseIP(s.config.UDPAddress),
		Port: s.config.UDPPort,
	}

	// Listen on UDP
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("failed to listen on UDP %s:%d: %w",
			s.config.UDPAddress, s.config.UDPPort, err)
	}

	s.udpReceiver = conn

	// Start receiver goroutine
	go s.udpReceiverLoop(conn)

	log.Printf("[INFO] UDP receiver listening on %s:%d", s.config.UDPAddress, s.config.UDPPort)
	return nil
}

// udpReceiverLoop continuously receives and processes UDP packets.
func (s *Server) udpReceiverLoop(conn *net.UDPConn) {
	// Buffer for receiving data (64KB)
	buffer := make([]byte, 65536)

	for {
		// Check if context is done
		select {
		case <-s.ctx.Done():
			log.Printf("[INFO] UDP receiver stopping")
			return
		default:
		}

		// Set read deadline to allow periodic context checking
		// conn.SetReadDeadline(time.Now().Add(1 * time.Second))

		// Read from UDP
		n, remoteAddr, err := conn.ReadFromUDP(buffer)
		if err != nil {
			// Check if context is done
			select {
			case <-s.ctx.Done():
				return
			default:
				// Log error and continue
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					continue // Timeout is expected
				}
				log.Printf("[WARN] UDP read error: %v", err)
				continue
			}
		}

		// Process received data
		if n > 0 {
			data := make([]byte, n)
			copy(data, buffer[:n])

			// Store event (non-blocking)
			go func() {
				if err := s.eventStore.StoreUDP(data); err != nil {
					log.Printf("[WARN] Failed to store UDP event from %s: %v", remoteAddr, err)
				} else {
					log.Printf("[DEBUG] Stored UDP event from %s (%d bytes)", remoteAddr, len(data))
				}
			}()
		}
	}
}

// StopUDPReceiver stops the UDP receiver.
func (s *Server) StopUDPReceiver() error {
	if s.udpReceiver != nil {
		if err := s.udpReceiver.Close(); err != nil {
			return fmt.Errorf("failed to close UDP receiver: %w", err)
		}
		s.udpReceiver = nil
		log.Printf("[INFO] UDP receiver stopped")
	}
	return nil
}

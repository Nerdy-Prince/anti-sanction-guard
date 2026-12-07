// --- 4. WEBRTC LEAK PREVENTION ---
    if (CFG.webrtcMask) {
      const origRTCPeerConnection = window.RTCPeerConnection;
      if (origRTCPeerConnection) {
        // Single helper to detect leaking candidates
        function isLeakingCandidate(cand) {
          if (!cand) return false;
          if (/typ srflx/.test(cand)) return true;
          // Raw-IP host: has an IP address in the candidate and typ host, but not .local
          if (/typ host/.test(cand) && /\d+\.\d+\.\d+\.\d+/.test(cand) && !cand.includes(".local")) return true;
          // IPv6 raw-IP host
          if (/typ host/.test(cand) && /[0-9a-fA-F]{1,4}:/.test(cand) && !cand.includes(".local")) return true;
          return false;
        }

        // Fabricate a candidate line with the exit IP (family-matched)
        function fabricateCandidate(cand, exitIp, exitIpFamily) {
          if (!exitIp) return "";
          // Parse the original candidate to preserve foundation, component-id, transport, priority, port
          const parts = cand.split(" ");
          if (parts.length < 7) return "";
          const foundation = parts[1];
          const componentId = parts[2];
          const transport = parts[3];
          const priority = parts[4];
          const port = parts[6];
          const typ = parts[7] === "srflx" ? "srflx" : "host";

          // Build candidate with exit IP
          let ip = exitIp;
          // If exit IP is IPv6 but original was IPv4 (or vice versa), we still use exit IP
          // as that's what the remote peer will see

          // Generate a deterministic component-id for the fabricated candidate
          const newFoundation = Math.floor(Math.random() * 1000000000).toString();
          const newPriority = priority; // Keep original priority

          return `a=candidate:${newFoundation} ${componentId} ${transport} ${newPriority} ${ip} ${port} typ ${typ} generation 0\r\n`;
        }

        // Filter SDP: replace leaking candidates with fabricated exit-node candidates
        // Keep: relay (TURN) and mDNS host candidates
        function filterSdp(sdp) {
          if (!sdp) return sdp;
          const exitIp = CFG.exitIp;
          const exitIpFamily = CFG.exitIpFamily || "IPv4";
          const spoofExit = CFG.webrtcSpoofExit !== false;

          // Process line by line
          return sdp.split("\r\n").map(line => {
            if (!line.startsWith("a=candidate:")) return line;

            // Keep mDNS host candidates (.local)
            if (line.includes(".local")) return line;
            // Keep relay (TURN) candidates
            if (line.includes(" typ relay ")) return line;

            // This is a leaking candidate (srflx or raw-IP host)
            if (isLeakingCandidate(line)) {
              if (spoofExit && exitIp) {
                // Replace with fabricated candidate carrying exit IP
                return fabricateCandidate(line, exitIp, exitIpFamily);
              }
              // Otherwise strip it
              return "";
            }
            return line;
          }).join("\r\n");
        }

        // Redact getStats local-candidate entries that expose real IPs
        function redactGetStats(stats) {
          if (!stats || !stats.forEach) return stats;
          const exitIp = CFG.exitIp;
          const spoofExit = CFG.webrtcSpoofExit !== false;
          stats.forEach(report => {
            if (report.type === "local-candidate" && report.candidateType) {
              if (isLeakingCandidate(report.ip || "")) {
                if (spoofExit && exitIp) {
                  report.ip = exitIp;
                  report.candidateType = report.candidateType === "srflx" ? "srflx" : "host";
                }
              }
            }
          });
          return stats;
        }

        const WrappedRTCPeerConnection = function (...args) {
          const pc = new origRTCPeerConnection(...args);
          const origCreateOffer = pc.createOffer.bind(pc);
          const origCreateAnswer = pc.createAnswer.bind(pc);
          const origSetLocalDescription = pc.setLocalDescription.bind(pc);
          const origGetStats = pc.getStats.bind(pc);
          const origOnIceCandidate = Object.getOwnPropertyDescriptor(pc, "onicecandidate");

          // Patch createOffer
          pc.createOffer = async function (options) {
            const offer = await origCreateOffer(options);
            if (offer.sdp) offer.sdp = filterSdp(offer.sdp);
            return offer;
          };

          // Patch createAnswer
          pc.createAnswer = async function (options) {
            const answer = await origCreateAnswer(options);
            if (answer.sdp) answer.sdp = filterSdp(answer.sdp);
            return answer;
          };

          // Patch setLocalDescription - filter SDP before passing to native
          pc.setLocalDescription = async function (description) {
            if (description && description.sdp) {
              description = { ...description, sdp: filterSdp(description.sdp) };
            }
            return origSetLocalDescription(description);
          };

          // Patch getStats - redact local-candidate entries
          pc.getStats = async function (selector) {
            const stats = await origGetStats(selector);
            return redactGetStats(stats);
          };

          // Filter localDescription getter
          const origLocalDesc = Object.getOwnPropertyDescriptor(pc, "localDescription");
          if (origLocalDesc) {
            Object.defineProperty(pc, "localDescription", {
              configurable: true,
              get() {
                const desc = origLocalDesc.get.call(this);
                if (desc && desc.sdp) {
                  return { ...desc, sdp: filterSdp(desc.sdp) };
                }
                return desc;
              }
            });
          }

          // Filter currentLocalDescription getter
          const origCurrentLocalDesc = Object.getOwnPropertyDescriptor(pc, "currentLocalDescription");
          if (origCurrentLocalDesc) {
            Object.defineProperty(pc, "currentLocalDescription", {
              configurable: true,
              get() {
                const desc = origCurrentLocalDesc.get.call(this);
                if (desc && desc.sdp) {
                  return { ...desc, sdp: filterSdp(desc.sdp) };
                }
                return desc;
              }
            });
          }

          // Filter pendingLocalDescription getter
          const origPendingLocalDesc = Object.getOwnPropertyDescriptor(pc, "pendingLocalDescription");
          if (origPendingLocalDesc) {
            Object.defineProperty(pc, "pendingLocalDescription", {
              configurable: true,
              get() {
                const desc = origPendingLocalDesc.get.call(this);
                if (desc && desc.sdp) {
                  return { ...desc, sdp: filterSdp(desc.sdp) };
                }
                return desc;
              }
            });
          }

          // Also filter onicecandidate events
          const origAddEventListener = pc.addEventListener.bind(pc);
          pc.addEventListener = function (type, listener, options) {
            if (type === "icecandidate") {
              const wrapped = (ev) => {
                if (ev.candidate && ev.candidate.candidate) {
                  const cand = ev.candidate.candidate;
                  if (isLeakingCandidate(cand)) {
                    if (CFG.webrtcSpoofExit !== false && CFG.exitIp) {
                      // Replace the candidate with a fabricated one
                      const newCand = fabricateCandidate(cand, CFG.exitIp, CFG.exitIpFamily || "IPv4");
                      if (newCand) {
                        // Create a new RTCIceCandidate with the fabricated SDP
                        try {
                          const parts = newCand.split(" ");
                          const candidateInit = {
                            candidate: newCand.substring(12).trim(), // Remove "a=candidate:"
                            sdpMid: ev.candidate.sdpMid,
                            sdpMLineIndex: ev.candidate.sdpMLineIndex
                          };
                          const newCandidate = new RTCIceCandidate(candidateInit);
                          // Dispatch a new event with the fabricated candidate
                          const newEv = new Event("icecandidate");
                          newEv.candidate = newCandidate;
                          listener(newEv);
                        } catch (e) {
                          // Fallback: swallow the leaking candidate
                        }
                      }
                    }
                    return; // Swallow the original leaking candidate
                  }
                }
                listener(ev);
              };
              return origAddEventListener(type, wrapped, options);
            }
            return origAddEventListener(type, listener, options);
          };

          // Wrap onicecandidate property
          Object.defineProperty(pc, "onicecandidate", {
            configurable: true,
            get() { return origOnIceCandidate?.get?.call(this); },
            set(fn) {
              if (fn) {
                const wrapped = (ev) => {
                  if (ev.candidate && ev.candidate.candidate) {
                    const cand = ev.candidate.candidate;
                    if (isLeakingCandidate(cand)) {
                      if (CFG.webrtcSpoofExit !== false && CFG.exitIp) {
                        const newCand = fabricateCandidate(cand, CFG.exitIp, CFG.exitIpFamily || "IPv4");
                        if (newCand) {
                          try {
                            const candidateInit = {
                              candidate: newCand.substring(12).trim(),
                              sdpMid: ev.candidate.sdpMid,
                              sdpMLineIndex: ev.candidate.sdpMLineIndex
                            };
                            const newCandidate = new RTCIceCandidate(candidateInit);
                            const newEv = new Event("icecandidate");
                            newEv.candidate = newCandidate;
                            fn(newEv);
                          } catch (e) {}
                        }
                      }
                      return; // Swallow original
                    }
                  }
                  fn(ev);
                };
                origOnIceCandidate?.set?.call(this, wrapped);
              } else {
                origOnIceCandidate?.set?.call(this, null);
              }
            }
          });

          return pc;
        };
        WrappedRTCPeerConnection.prototype = origRTCPeerConnection.prototype;

        // Also patch the original prototype so direct instantiation works (for test compatibility)
        if (origRTCPeerConnection.prototype.createOffer) {
          const origCreateOffer = origRTCPeerConnection.prototype.createOffer;
          origRTCPeerConnection.prototype.createOffer = async function (options) {
            const offer = await origCreateOffer.call(this, options);
            if (offer.sdp) offer.sdp = filterSdp(offer.sdp);
            return offer;
          };
        }
        if (origRTCPeerConnection.prototype.createAnswer) {
          const origCreateAnswer = origRTCPeerConnection.prototype.createAnswer;
          origRTCPeerConnection.prototype.createAnswer = async function (options) {
            const answer = await origCreateAnswer.call(this, options);
            if (answer.sdp) answer.sdp = filterSdp(answer.sdp);
            return answer;
          };
        }
        if (origRTCPeerConnection.prototype.setLocalDescription) {
          const origSetLocalDescription = origRTCPeerConnection.prototype.setLocalDescription;
          origRTCPeerConnection.prototype.setLocalDescription = function (d) {
            if (d && d.sdp) {
              d = { ...d, sdp: filterSdp(d.sdp) };
            }
            const result = origSetLocalDescription.call(this, d);
            // Filter localDescription getter
            const origLocalDesc = Object.getOwnPropertyDescriptor(this, "localDescription");
            if (origLocalDesc && origLocalDesc.get) {
              const originalGet = origLocalDesc.get;
              Object.defineProperty(this, "localDescription", {
                configurable: true,
                get() {
                  const desc = originalGet.call(this);
                  if (desc && desc.sdp) return { ...desc, sdp: filterSdp(desc.sdp) };
                  return desc;
                }
              });
            }
            // Filter currentLocalDescription getter
            const origCurrentLocalDesc = Object.getOwnPropertyDescriptor(this, "currentLocalDescription");
            if (origCurrentLocalDesc && origCurrentLocalDesc.get) {
              const originalGet = origCurrentLocalDesc.get;
              Object.defineProperty(this, "currentLocalDescription", {
                configurable: true,
                get() {
                  const desc = originalGet.call(this);
                  if (desc && desc.sdp) return { ...desc, sdp: filterSdp(desc.sdp) };
                  return desc;
                }
              });
            }
            // Filter pendingLocalDescription getter
            const origPendingLocalDesc = Object.getOwnPropertyDescriptor(this, "pendingLocalDescription");
            if (origPendingLocalDesc && origPendingLocalDesc.get) {
              const originalGet = origPendingLocalDesc.get;
              Object.defineProperty(this, "pendingLocalDescription", {
                configurable: true,
                get() {
                  const desc = originalGet.call(this);
                  if (desc && desc.sdp) return { ...desc, sdp: filterSdp(desc.sdp) };
                  return desc;
                }
              });
            }
            return result;
          };
        }

        // Patch getStats on prototype
        if (origRTCPeerConnection.prototype.getStats) {
          const origGetStats = origRTCPeerConnection.prototype.getStats;
          origRTCPeerConnection.prototype.getStats = async function (selector) {
            const stats = await origGetStats.call(this, selector);
            return redactGetStats(stats);
          };
        }

        // Patch addEventListener on prototype - track wrapped listeners for removal
        const origAddEventListener = origRTCPeerConnection.prototype.addEventListener;
        if (origAddEventListener) {
          // Ensure each instance has a Map to track wrapped listeners - wrap the constructor
          const origConstruct = origRTCPeerConnection;
          window.RTCPeerConnection = function (...args) {
            const pc = new origConstruct(...args);
            pc._asgWrappedListeners = new Map();
            return pc;
          };
          window.RTCPeerConnection.prototype = origRTCPeerConnection.prototype;

          // Also patch the prototype's addEventListener to track wrapped listeners
          // This handles cases where instances are created without the wrapper constructor
          const protoAddEventListener = origRTCPeerConnection.prototype.addEventListener;
          if (protoAddEventListener) {
            origRTCPeerConnection.prototype.addEventListener = function (type, listener, options) {
              if (type === "icecandidate") {
                const wrapped = (ev) => {
                  if (ev.candidate && ev.candidate.candidate) {
                    const cand = ev.candidate.candidate;
                    if (isLeakingCandidate(cand)) {
                      if (CFG.webrtcSpoofExit !== false && CFG.exitIp) {
                        const newCand = fabricateCandidate(cand, CFG.exitIp, CFG.exitIpFamily || "IPv4");
                        if (newCand) {
                          try {
                            const candidateInit = {
                              candidate: newCand.substring(12).trim(),
                              sdpMid: ev.candidate.sdpMid,
                              sdpMLineIndex: ev.candidate.sdpMLineIndex
                            };
                            const newCandidate = new RTCIceCandidate(candidateInit);
                            const newEv = new Event("icecandidate");
                            newEv.candidate = newCandidate;
                            listener(newEv);
                          } catch (e) {}
                        }
                      }
                      return; // Swallow the leaking candidate
                    }
                  }
                  listener(ev);
                };
                // Track the wrapped listener for removal
                if (!this._asgWrappedListeners) this._asgWrappedListeners = new Map();
                this._asgWrappedListeners.set(listener, wrapped);
                return protoAddEventListener.call(this, type, wrapped, options);
              }
              return protoAddEventListener.call(this, type, listener, options);
            };
          }
        }

        // Patch removeEventListener on prototype - must unwrap the listener
        const origRemoveEventListener = origRTCPeerConnection.prototype.removeEventListener;
        if (origRemoveEventListener) {
          origRTCPeerConnection.prototype.removeEventListener = function (type, listener, options) {
            // Find and unwrap the listener if it was wrapped
            if (type === "icecandidate" && this._asgWrappedListeners) {
              const wrapped = this._asgWrappedListeners.get(listener);
              if (wrapped) {
                this._asgWrappedListeners.delete(listener);
                return origRemoveEventListener.call(this, type, wrapped, options);
              }
            }
            return origRemoveEventListener.call(this, type, listener, options);
          };
        }

        // Patch onicecandidate property on prototype
        const origOnIceCandidate = Object.getOwnPropertyDescriptor(origRTCPeerConnection.prototype, "onicecandidate");
        if (origOnIceCandidate) {
          Object.defineProperty(origRTCPeerConnection.prototype, "onicecandidate", {
            configurable: true,
            get() { return origOnIceCandidate.get?.call(this); },
            set(fn) {
              if (fn) {
                const wrapped = (ev) => {
                  if (ev.candidate && ev.candidate.candidate) {
                    const cand = ev.candidate.candidate;
                    if (isLeakingCandidate(cand)) {
                      if (CFG.webrtcSpoofExit !== false && CFG.exitIp) {
                        const newCand = fabricateCandidate(cand, CFG.exitIp, CFG.exitIpFamily || "IPv4");
                        if (newCand) {
                          try {
                            const candidateInit = {
                              candidate: newCand.substring(12).trim(),
                              sdpMid: ev.candidate.sdpMid,
                              sdpMLineIndex: ev.candidate.sdpMLineIndex
                            };
                            const newCandidate = new RTCIceCandidate(candidateInit);
                            const newEv = new Event("icecandidate");
                            newEv.candidate = newCandidate;
                            fn(newEv);
                          } catch (e) {}
                        }
                      }
                      return; // Swallow original
                    }
                  }
                  fn(ev);
                };
                origOnIceCandidate.set?.call(this, wrapped);
              } else {
                origOnIceCandidate.set?.call(this, null);
              }
            }
          });
        }

        for (const k of Object.keys(origRTCPeerConnection)) {
          try { WrappedRTCPeerConnection[k] = origRTCPeerConnection[k]; } catch (e) {}
        }
        window.RTCPeerConnection = WrappedRTCPeerConnection;
      }
    }
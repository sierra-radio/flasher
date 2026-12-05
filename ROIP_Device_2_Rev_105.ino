/*
 * ============================================================================
 *  ROIP Device Rev 1 — Firmware, First Pass (full duplex)
 *  EETree LLC
 * ============================================================================
 *
 *  Builds on the hardware bring-up skeleton (ROIP_Device_Rev1.ino) with a
 *  working first pass at the actual RoIP application: full-duplex audio
 *  over UDP gated independently by PTT_INPUT and remote packet arrival,
 *  DCN RS-485 over TCP with password auth, and runtime-configurable
 *  network/audio settings over the USB console. Pin map is unchanged and
 *  still traces back to the verified schematic netlist.
 *
 *  SIGNAL MODEL (corrected from an earlier pass that had this backwards):
 *   - PTT_INPUT (J3 pin4, appears at U2/ESP32 pin9 = IO16) is an INPUT.
 *     An external device pulls it low to request "start sending my mic
 *     audio to the network peer."
 *   - COR_OUTPUT (J3 pin2, driven from U2/ESP32 pin8 = IO15) is an
 *     OUTPUT. This device drives it high — inverted/buffered by U3 to an
 *     active-low signal at J3 — to indicate "audio is arriving from the
 *     network peer," mimicking a receiver's squelch opening for whatever
 *     is downstream on J3.
 *   These are independent per-box signals, not the RX/TX sides of one
 *   shared radio, so full duplex has no RF-level caveat here: my own
 *   PTT_INPUT being active doesn't interact with the peer's audio
 *   asserting my COR_OUTPUT.
 *
 *  SCOPE OF THIS PASS — what's real vs. placeholder:
 *   - Ethernet init, I2C, I2S, ES8311 bring-up: verified against the
 *     ES8311 User Guide and bench-tested. Two real bugs found and fixed
 *     via the standalone bring-up tests: init order must be I2S before
 *     the codec power-up sequence (codec is I2S slave, needs stable
 *     MCLK/BCLK during VMID charge-up), and register 0x01 must be 0x3F
 *     not 0x3C (0x3C leaves the analog ADC/DAC clocks off, silencing the
 *     DAC). See setupCodec() for details.
 *   - Audio path: raw 16-bit PCM over UDP, NOT Opus. Getting full-duplex
 *     streaming proven first, then swapping in Opus later, seemed like
 *     the safer order of operations. At 16kHz/16-bit mono that's
 *     ~256kbps per direction, comfortably inside your Ethernet link.
 *     Hardened through two-board bring-up testing: a jitter buffer with a
 *     tuned depth/resync policy (serviceJitterPlayout/jitterBufferPut),
 *     PTT_INPUT debounced, and a mono/stereo I2S buffer mismatch fixed on
 *     both capture and playback (see streamMicToNetwork/
 *     serviceJitterPlayout comments for the full story if this ever
 *     needs revisiting).
 *   - When PTT_INPUT is inactive, no audio frames are sent — only a
 *     small periodic keepalive marker, so the peer can tell "idle" from
 *     "link actually down."
 *   - DCN RS-485: transparent byte-level bridge over TCP with shared-
 *     password auth (set locally via //setpassword, never over the
 *     network). v80: with //setaddr set, DCN frames /FFTT:PAYLOAD:XX
 *     addressed to this board (TT) are taken off the bridge and run by
 *     the DCN command processor; everything else is forwarded as-is.
 *   - Network/audio config (remote IP/port, local port, RX/TX audio
 *     level, link password, MAC override, static IP/DHCP, DCN baud, and
 *     more) is settable over USB console and persisted in NVS — send
 *     //help for the help topics, or //config for current settings.
 *     Most settings apply immediately; static IP/DHCP/MAC changes need a
 *     //reboot to take effect (see setupEthernet(), only run once at boot).
 *   - SSD1309/16x2-LCD status display: mode button advances through 13
 *     pages (no auto-rotation) -- STATUS (v94, default on boot) ->
 *     SUMMARY -> LINK CHECK (v83) -> SECURITY (v94) -> LINK -> AUDIO -> LEVELS (v83) -> SERIAL -> DCN MONITOR (live plain-text tail of RS-485<->
 *     network traffic, both directions) -> GPIO -> DATA RATE (v81: out/in
 *     meters, total rate and data volume) -> SCOPE IN (live mic
 *     waveform) -> SCOPE OUT (live decoded peer-audio waveform) -> back
 *     to SUMMARY. The two scope pages are SSD1309-only (a 2-line LCD
 *     can't render a waveform); LCD builds show a placeholder there
 *     instead. DCN MONITOR works on both display types. See
 *     serviceDisplay()/serviceModeButton().
 *   - No web/DCN config UI, no OTA yet.
 *   - v87: LOW IDLE TRAFFIC (//lowtraffic) and SERIAL CHANNEL 2 (//serial2).
 *     See the LOW IDLE TRAFFIC and SERIAL CHANNEL 2 sections.
 *   - v88: NEXT-GENERATION BOARD I/O EXPANDER (MCP23017 at I2C 0x20): LEDs
 *     and the configuration DIP switch. See that section.
 *   - v89: DC OFFSET REMOVED FROM THE INPUT. The ES8311's ADC high-pass was
 *     written "frozen" (reg 0x1C = 0x4C), so the ADC's own offset, multiplied
 *     by the PGA and ADC_VOLUME gain, went to the network (about 15 % of full
 *     scale measured on one board). The codec's high-pass now runs (0x1B =
 *     0x0A, 0x1C = 0x6A, the values Espressif's ES8311 driver uses), and a
 *     ~10 Hz software DC blocker follows it in afProcessInput(). //levels
 *     shows the input's DC offset.
 *   - v90: PL FILTER (//plfilter): steep high-pass on the input that removes
 *     CTCSS (PL) tones -- 8th-order elliptic, flat above 230 Hz, 60 dB down
 *     at 192.8 Hz and below. FAILOVER (//failover, //remoteip2,
 *     //setpassword2): if remote site #1 can't be reached, the board tries
 *     site #2 with its own password, and while on #2 checks every 5 minutes
 *     whether #1 is back. New defaults: u-law codec, input de-emphasis,
 *     output pre-emphasis (settings already saved on a board are kept).
 *     //help shows 20 lines at a time.
 *   - v91: SECURE LINKS -- the //setpassword key is stretched into a link
 *     key (never sent); a handshake on the serial link proves both ends
 *     hold it, then every packet is tagged (AUTH) or encrypted (ENCRYPT,
 *     //encrypt,on). See roip_seclink.h and the secure-links spec.
 *   - v92: GCM FIX FOR THE ESP32. ESP-IDF's hardware AES-GCM layer rejects
 *     a NULL input/output pointer even when the length is 0 ("esp-aes-gcm:
 *     No input supplied"), where stock mbedTLS accepts it. AUTH packets
 *     (tag only) and empty payloads hit that case, so sealing/opening failed
 *     as soon as a link key was set. The GCM calls in roip_seclink.h now get
 *     a non-NULL scratch pointer when theirs is NULL (see the shim just
 *     before #include "roip_seclink.h"); the shared header is unchanged.
 *   - v93: SELF-CONTAINED. roip_seclink.h is pasted into the sketch (SECLINK
 *     CORE markers, just before faultLogAdd()), so a new Rev folder builds
 *     with nothing to copy in. The v92 macro shim is replaced by the real
 *     fix inside rsl_gcm(): no NULL pointers reach ESP-IDF's GCM calls.
 *   - v94: STARTUP CHECK and SECURITY display pages. STARTUP CHECK is the page
 *     at power-up: Ethernet, the link to the hub/box, authentication,
 *     encryption, audio, serial 1, serial 2 and GPIO, each ticked when it
 *     works (dots while starting, a cross once it should be up, a dash when
 *     turned off). When all are up it says ALL SYSTEMS UP, holds 2 s and moves
 *     to SUMMARY. SECURITY (after LINK CHECK in the rotation) shows whether
 *     authentication and encryption are on and working -- working means
 *     verified packets are arriving -- the key fingerprint, packets verified
 *     and failed, and why the secure link isn't up when it isn't.
 *   - v95: STARTUP CHECK is renamed STATUS and is the normal page: it stays
 *     on screen after boot and keeps showing the current state (no automatic
 *     move to SUMMARY). //displaykey,on|off shows or hides the key fingerprint
 *     on the SECURITY page (on by default, saved). SECURITY page text in the
 *     small 5x7 font so the whole fingerprint fits on one line.
 *   - v96: //setup asks for the ports after the remote address: audio,
 *     heartbeat, GPIO, remote TCP, local TCP and serial channel 2. Change the
 *     audio port and the rest of the defaults follow it (7320 -> 7321, 7322,
 *     7323, 7323, 7324), so a hub's port block is one answer plus Enters.
 *   - v97: SERIAL LINK KEEPALIVE. On a secure serial link (channel 1 and 2)
 *     each end sends an empty sealed record after 2 s with nothing sent
 *     (5 s with //lowtraffic,max). Once the other end has sent one, about
 *     three of its intervals of silence (~6.5 s) mean the path is gone: the
 *     connection is closed and redialed, and STATUS shows the serial channel
 *     with a cross. Older boxes (v91-96) and hubs (3.62-3.74) ignore empty
 *     records and never send them, so with them the old checks still apply.
 *     STATUS also shows Serial 1/2 down at once while Ethernet is unplugged.
 *     //lowtraffic is ON by default (a board with the setting saved keeps
 *     it). //displaykey is off by default; //displaykey,full prints the link
 *     key(s) themselves on the USB console (never on the display or DCN).
 *   - v98: IDLE DAC MUTE (//idlemute). With nothing to play -- no audio from
 *     the remote, COR_OUTPUT released, and the frames going to the DAC
 *     silent for //idlemute's hang time (1.5 s) -- the ES8311's DAC is muted
 *     (REG31 DSMMUTE+DEMMUTE, the bits Espressif's driver uses), so the
 *     codec's idle noise doesn't reach the audio out. It unmutes on the
 *     first frame with sound in it, or the moment COR_OUTPUT asserts; that
 *     frame plays after the DAC queue (tens of ms) so nothing is clipped.
 *     I2S keeps running throughout (stopping it gave a buzzy restart in the
 *     past). //idlemute,on|off, //idlemute,<ms> for the hang (200-10000),
 *     saved; on by default. If idle noise is still there with the DAC
 *     muted, it's coupling after the DAC (output stage, supply or ground),
 *     not the codec.
 *   - v99: HUB COMMAND CHANNEL. A roip-hub (3.81+) can run console commands
 *     on the board over the hub link itself: no //setaddr, no DCN address,
 *     no RS-485 bus time. They travel on the heartbeat channel, sealed like
 *     everything else on a v91+ secure link, and are taken only from a
 *     secure session whose other end is a hub (never in //legacy mode, never
 *     from another box). Request "CM" + id + command text (no //); reply
 *     "CR" + id + chunk number + flags (last, refused, error) + up to 480
 *     bytes of the console output, so the hub sees the whole reply, not just
 *     the first line. A retried request (same id) gets the saved reply
 *     without running the command again. The allowed list is the DCN one plus
 *     reboot (answered first, restarts 1 s later), levels and security.
 *     Heartbeats advertise it with HB_CAP_CMD (0x08). Each command is logged
 *     on the USB console as [HUB].
 *   - v100: PL FILTER ON THE OUTPUT TOO. The same steep 230 Hz high-pass can
 *     now run on audio going out to the radio (network -> DAC), with its own
 *     filter state. //plfilter,out,on|off sets the output, //plfilter,in,...
 *     the input, //plfilter,both,... both; plain //plfilter,on|off still sets
 *     the input only, as before. It runs first in the output chain, ahead of
 *     the output emphasis and the 3 kHz low-pass. Off by default, saved
 *     (key "plfout").
 *   - v101: HELP AND CONFIG BY TOPIC. //help lists the topics with one line
 *     each; //help,<topic> shows that section only (audio, filters, link,
 *     network ...), //help,all the whole list (paged as before). //config the
 *     same way: //config lists its sections, //config,<topic> prints one,
 *     //config,all (and //net, unchanged) the whole page. A topic can be
 *     shortened while it stays unique (//help,fil). //levelin,0-100 and
 *     //levelout,0-100 replace //rxlevel and //txlevel, whose names read
 *     backwards on a repeater (rx level was the level of audio coming IN from
 *     the radio). The old names still work, also from the hub and over DCN.
 *     The PL filter help explains what it removes, which path to use and when
 *     to leave it off; //plfilter on its own shows its state. FW_VERSION_NUM
 *     fixed: v100 still reported 99 on the display, in //config and to the hub.
 *   - v103: FIRMWARE UPDATE OVER THE NETWORK. //fwupdate,<url>,<size>,<sha256>
 *     (normally sent by roip-hub 4.05's Admin > Firmware page over the hub
 *     command channel) fetches the image with HTTP over Ethernet from the
 *     roip-cockpit firmware server, a chunk per loop pass so audio and the
 *     link keep running, into the OTHER app slot. It must carry the product
 *     marker SRSFWID:ROIP551:<ver>: (every image from v103 on has it), match
 *     the SHA-256 the hub sent over the authenticated link, and pass ESP-IDF's
 *     own image check, or the slot is abandoned and nothing changes. Then it
 *     boots on trial: 30 s of a working link to the hub/box confirms it; a
 *     4th boot without that, or 10 minutes, sends the board back to the old
 *     firmware (and the bootloader's rollback catches a crash). The settings
 *     (NVS) are a separate partition and are never written by an update.
 *     Needs a partition table with ota_0 and ota_1 (//partitions shows it).
 *     //export prints every setting as //import lines, a backup for a USB
 *     flash that erases the chip; //import puts one back.
 *   - v104: the SRSFWID marker is in the .bin now. In v103 nothing read
 *     SRS_FW_ID, so the linker's --gc-sections dropped it ("used" doesn't stop
 *     that) and the cockpit and the boards refused v103 images as having no
 *     marker. printFwStatus() prints it (id=), which keeps it.
 *   - v105: FIRMWARE SCREEN. While a network update runs the display shows it
 *     instead of the normal page: connecting, downloading (KB, %, a bar),
 *     written and checked / rebooting, or why it failed (30 s); after the
 *     restart: on trial with the link countdown to 30 s, confirmed and kept
 *     (15 s), or rolled back with the reason (30 s). Then the normal page
 *     returns. //version prints one line; //version,all the whole history.
 *
 * ============================================================================
 */

#include <SPI.h>
#include <Ethernet.h>
#include <EthernetUdp.h>
#include <Dns.h> // DNSClient -- resolves a //remoteip hostname (dynamic DNS), v67
// v80: direct W5500 socket access for //ping (ICMP needs an IP-raw socket, which
// the Ethernet library has no public API for). Ethernet 2.0.2 internals.
#include <utility/w5100.h>
#include <Wire.h>
// v72: Wi-Fi is used ONLY in setup mode (mode button held at power-up --
// see runConfigPortal()). Normal operation never turns the radio on.
#include <WiFi.h>
#include <WebServer.h>
#include <DNSServer.h>
// Opus library confirmed installed — enables the real Opus code path
// (see the OPUS INTEGRATION note further down) instead of the PCM-only
// stub. Comment this out if building without the Opus library present.
#define ROIP_HAVE_OPUS

#include <driver/i2s.h>
#include <math.h>
#include <Preferences.h>
#include <string.h> // memset, used by the Opus stub/scaffold below
#include <freertos/FreeRTOS.h> // xTaskCreatePinnedToCore, QueueHandle_t, etc. — used by the dedicated Opus task
#include <freertos/task.h>
#include <freertos/queue.h>
#include <esp_task_wdt.h>   // v82: loop watchdog
#include <esp_system.h>     // v82: esp_reset_reason()
#include "qrcode.h"         // v83: ESP-IDF QR generator (part of the core) for the Wi-Fi setup screen
// v93: roip_seclink.h is pasted further down (SECLINK CORE, just before
// faultLogAdd()) -- the sketch no longer needs the header file.
#include <esp_random.h>     // v91: esp_fill_random() for nonces and //genkey

// ============================================================================
// DISPLAY SELECTION — compile-time, same pattern as the Gen 4 Station
// Controller firmware (#define DISPLAY_SSD1309 there). Define exactly one
// of these, or neither for headless operation (status still available via
// the USB console and //status-equivalent commands). Both display types
// share the existing I2C bus (Wire, IO8/IO9) already used by the ES8311 —
// no new pins required, and no address conflict: ES8311 is 0x18, the
// SSD1309 module is 0x3C, and the LCD1602 PCF8574 backpack is 0x27.
// ============================================================================
#define DISPLAY_SSD1309
// #define DISPLAY_LCD16X2

#ifdef DISPLAY_SSD1309
#include <U8g2lib.h>
#endif
#ifdef DISPLAY_LCD16X2
#include <LiquidCrystal_I2C.h>
#endif

// AdaptiveTier has to be declared THIS early, immediately after the
// includes — not just "before the function that uses it" as a normal
// C++ translation unit would require. Arduino's build step scans the
// whole sketch and inserts every function's auto-generated prototype as
// one block right after the includes, before any of the sketch's own
// declarations — including ones textually earlier in the file, like an
// enum placed further down but still before the function itself. A
// function taking a custom type as a parameter needs that type visible
// at the prototype's insertion point, not just at the function's own
// definition. Confirmed by two rounds of the same real compiler error
// ("AdaptiveTier was not declared in this scope") after moving the enum
// to a spot that still wasn't early enough — this location is.
enum AdaptiveTier { TIER_GOOD, TIER_DEGRADED, TIER_POOR };

// Same early-declaration reasoning as AdaptiveTier above — these are
// used as parameters/members by functions defined much later, and
// Arduino's auto-generated prototypes need the type visible this early.
#define MAX_OPUS_PACKET_BYTES 400 // generous margin above anything Opus produces at 32-64kbps/10ms frames
// 160, not SAMPLES_PER_PACKET — that constant isn't declared until much
// later in the file (with the rest of the audio config), and struct
// member array sizes need to see it right here. Hardcoded on purpose
// rather than moving SAMPLES_PER_PACKET itself, which is referenced in
// many places elsewhere and safer left where it is. Must match
// SAMPLES_PER_PACKET's actual value if that's ever changed.
#define OPUS_TASK_FRAME_SAMPLES 160
#define OPUS_MAX_SAMPLES 320 // v85: one Opus packet may carry 20 ms (two 10 ms frames)
enum OpusOpType { OPUS_OP_ENCODE, OPUS_OP_DECODE };
struct OpusRequest {
  OpusOpType op;
  int16_t samples[OPUS_MAX_SAMPLES];         // input for encode
  int frameSamples;                          // v85: encode: samples in; decode: max (or exact, for FEC) out
  bool decodeFec;                            // v85: decode the FEC copy of the PREVIOUS packet from this one
  uint8_t encodedIn[MAX_OPUS_PACKET_BYTES];  // input for decode
  int encodedInLen;                          // 0 signals a lost packet to decode (Opus PLC)
};
struct OpusResponse {
  int16_t samplesOut[OPUS_MAX_SAMPLES];      // output for decode
  int decodedSamples;                        // v85: samples decode produced (160 or 320)
  uint8_t encodedOut[MAX_OPUS_PACKET_BYTES]; // output for encode
  int encodedOutLen;                         // bytes produced by encode
};
AdaptiveTier currentTier = TIER_GOOD;

// Declared this early for the same reason as AdaptiveTier above: a plain
// global variable (unlike a function) does NOT get auto-hoisted by
// Arduino's prototype generation, so it has to physically appear in the
// file before the first function that reads it -- serviceDisplay(),
// which is defined not far below. Learned this the hard way via a real
// "was not declared in this scope" compiler error after first placing
// this right next to serviceIncomingAudio() instead, which is textually
// much later in the file despite being the function that writes it.
uint8_t lastIncomingCodec = 0xFF; // AUDIO_PKT_* of the last real audio frame received; 0xFF = none yet

// Snapshots for the PAGE_SCOPE_IN/PAGE_SCOPE_OUT live waveform display
// pages. Sized with OPUS_TASK_FRAME_SAMPLES (declared just above, =160)
// rather than SAMPLES_PER_PACKET for the same early-declaration reason —
// SAMPLES_PER_PACKET itself isn't declared until much later in the file.
// scopeInSamples: local mic capture, updated by serviceScopeCapture()
// (only runs while PAGE_SCOPE_IN is the active page — see there for why)
// or piggybacked off streamMicToNetwork() while PTT is actually held.
// scopeOutSamples: decoded audio about to be played from the peer,
// updated every tick in serviceJitterPlayout() regardless of which page
// is showing (cheap, already has the data in hand).
int16_t scopeInSamples[OPUS_TASK_FRAME_SAMPLES] = {0};
int16_t scopeOutSamples[OPUS_TASK_FRAME_SAMPLES] = {0};
// Scope page vertical gain (v65), //scopegain -- 1-16 = fixed multiplier
// (trace clips at the band edges), 0 = auto (each frame scaled to fill).
// Persisted in NVS. Default 2x: a 50%-level tone fills the band without
// clipping (at 1x, full-scale int16 filled it, so typical levels looked small).
const uint8_t SCOPE_GAIN_DEFAULT = 2;
uint8_t scopeGainIn = SCOPE_GAIN_DEFAULT;
uint8_t scopeGainOut = SCOPE_GAIN_DEFAULT;

// Same early-declaration reasoning as AdaptiveTier/OpusRequest/OpusResponse
// above: drawLinkPageSsd1309()/drawAudioPageSsd1309()/drawSerialPageSsd1309()/drawGpioPageSsd1309()
// (and their LCD equivalents) take a `const DisplaySnapshot &s` parameter,
// and Arduino's auto-generated prototype for those functions gets inserted
// here — right after the includes — regardless of where the functions or
// this struct are textually defined later in the file. Confirmed by the
// real compiler error ("DisplaySnapshot does not name a type") when this
// enum/struct pair lived down in the DISPLAY section instead.
enum DisplayPage { PAGE_BOOT, PAGE_SUMMARY, PAGE_LINK_CHECK, PAGE_SECURITY, PAGE_LINK, PAGE_AUDIO, PAGE_LEVELS, PAGE_SERIAL, PAGE_DCN_MONITOR, PAGE_GPIO, PAGE_DATA_RATE, PAGE_SCOPE_IN, PAGE_SCOPE_OUT, DISPLAY_PAGE_COUNT };
// v76: audio filter sections (see AUDIO FILTERS). Declared this early for the
// same prototype-hoisting reason as the types above: afBiquadRun() and
// afFirstOrderRun() take these as parameters.
struct AfBiquad { float b0, b1, b2, a1, a2, z1, z2; };
struct AfFirstOrder { float b0, b1, a1, z1; };

struct DisplaySnapshot {
  DisplayPage page = (DisplayPage)-1; // force a redraw on first call
  bool linkUp = false;
  bool gwBad = false;       // v74: next hop (gateway) doesn't answer -- see udpSendToPeer()
  IPAddress ip = IPAddress(0, 0, 0, 0);
  bool peerAlive = false;
  bool ptt = false;
  bool audioTx = false;     // audio actually being sent to the peer right now (PTT, test tone, or unkey sequence)
  bool cor = false;
  bool dcnConnected = false;
  bool dcnAuthed = false;
  bool dcnDataActive = false; // serial bytes crossed the RS-485<->IP bridge recently
  uint8_t ser2State = 0;      // v87: 0 = channel 2 off, 1 = not connected, 2 = connected
  bool ser2DataActive = false;
  bool gpioIn1 = false;
  bool gpioIn2 = false;
  bool gpioOut1 = false;
  bool gpioOut2 = false;
  uint8_t incomingCodec = 0xFF; // AUDIO_PKT_* of the last real audio frame actually received;
                                // 0xFF = "nothing received yet" (distinct from any real codec ID)
  uint32_t bootSig = 0xFFFFFFFF;  // v94: what the STATUS page shows (redraw when it changes)
  uint32_t secSig = 0xFFFFFFFF;   // v94: what the SECURITY page shows
};

// v94: one status per item on the STATUS and SECURITY pages. Declared up here
// for the same prototype-hoisting reason as DisplaySnapshot (linkHealth() takes it).
enum { HS_FAIL = 0, HS_OK = 1, HS_WAIT = 3, HS_OFF = 4 };
struct LinkHealth {
  uint8_t eth, link, auth, enc, audio, ser1, ser2, gpio;
  bool allUp;
  const char* note;          // the first thing not working, or "ALL SYSTEMS UP"
};

// ============================================================================
// GATED CONSOLE LOGGING (v62) -- //console,on|off mutes all background log
// output (status, [DIAG]/[STALL]/[PERIOD], COR, DHCP, DCN, etc.) without
// touching console INPUT. Background prints go through Log; command replies
// (handleConsoleLine/printHelp/printNetStatus), the up-arrow echo, and the
// boot banner stay on Serial so they're always visible -- including the
// //console,on confirmation itself. Muted bytes are dropped before reaching
// the UART, so they also can't block on a full TX buffer.
// Declared this early for the same reason as the types above: global
// objects aren't hoisted by Arduino's prototype generation, and Log is used
// by functions defined well before the rest of the console globals.
// Not persisted: always comes up ON at boot so a fresh unit is never silent.
// ============================================================================
bool consoleOutputEnabled = false; // default OFF -- //console,on to see background logging

class GatedLog : public Print {
public:
  size_t write(uint8_t c) override {
    return consoleOutputEnabled ? Serial.write(c) : 1;
  }
  size_t write(const uint8_t* buf, size_t n) override {
    return consoleOutputEnabled ? Serial.write(buf, n) : n;
  }
};
GatedLog Log;

// ============================================================================
// CONSOLE OUTPUT (v80) -- every command reply and status page prints through
// Con instead of Serial. Normally Con just passes everything to Serial, so
// nothing changes on the USB console. While a DCN command (see DCN COMMAND
// PROCESSOR) is running, Con also keeps a copy of what was printed, so the
// result can be sent back over DCN as the reply. conEcho = false keeps a
// DCN command's output off the USB console (used while //setup is asking
// questions, so it can't print over a prompt).
// ============================================================================
bool conCaptureActive = false;
bool conEcho = true;
String conCapture = "";
unsigned int CON_CAPTURE_MAX = 600;   // v99: raised to 1400 while a hub command runs

// v90: //help pager -- the help text is collected here, then shown
// PAGER_LINES at a time; a key shows the next page (Q stops). Non-blocking:
// loop() keeps running while it waits for the key.
bool pagerCapture = false;
String pagerBuf = "";
bool pagerActive = false;
unsigned int pagerPos = 0;
const int PAGER_LINES = 20;

bool conMute = false;   // v101: drops output (//config,<topic> prints only its section)

// v101: help and //config topics (declared here: handleConsoleLine() uses them, and globals aren't hoisted)
const int HELP_TOPICS = 14;
const char* const HELP_NAME[HELP_TOPICS] = {
  "status", "setup", "link", "security", "failover", "network", "audio",
  "filters", "ptt", "gpio", "serial", "traffic", "dcn", "system"
};
const char* const HELP_DESC[HELP_TOPICS] = {
  "status pages, link tests, levels, logs",
  "guided setup, factory reset, ping",
  "remote site, ports, link key, connect",
  "authentication, encryption, legacy mode",
  "backup remote site #2",
  "DHCP, static IP, DNS, MAC",
  "levels in and out, codec, Opus, audio ports",
  "emphasis, PL (CTCSS) filter, high-pass, low-pass, idle mute",
  "PTT delay, audio timeout, unkey tone",
  "GPIO pass-through and testing",
  "serial channel 2, serial ports, RS-485",
  "low idle traffic and keepalives",
  "DCN command processor and addressing",
  "display, debug, mode button, reboot"
};

int helpTopicSel = -1;   // -1 = all sections

const int CFG_TOPICS = 12;
const char* const CFG_NAME[CFG_TOPICS] = {
  "device", "network", "remote", "dcn", "board", "serial", "ports", "audio", "timing", "unkey", "gpio", "diag"
};
const char* const CFG_TITLE[CFG_TOPICS] = {
  "DEVICE", "NETWORK", "REMOTE SITE", "DCN SERIAL LINK", "BOARD", "SERIAL CHANNEL 2", "PORTS (must match the peer)",
  "AUDIO", "TIMING", "UNKEY TONE", "GPIO PASS-THROUGH", "DIAGNOSTICS"
};
const char* const CFG_DESC[CFG_TOPICS] = {
  "firmware, MAC address, uptime",
  "Ethernet, DHCP / static IP, gateway, DNS",
  "remote sites, failover, security, heartbeat",
  "serial (DCN) link, RS-485, DCN address",
  "board type, I/O expander, DIP switch",
  "serial channel 2 to the hub",
  "UDP and TCP ports",
  "codec, levels in and out, emphasis, filters, jitter",
  "audio timeout, COR hang, heartbeat, keepalives",
  "unkey tone and beeps",
  "GPIO pass-through",
  "logging, display, loop timing, data rate, fault log"
};

int cfgTopicSel = -1;    // -1 = the whole page


class ConsoleOut : public Print {
public:
  size_t write(uint8_t c) override {
    if (conMute) return 1;
    if (pagerCapture) { pagerBuf += (char)c; return 1; }
    if (conCaptureActive && conCapture.length() < CON_CAPTURE_MAX) conCapture += (char)c;
    return conEcho ? Serial.write(c) : 1;
  }
  size_t write(const uint8_t* buf, size_t n) override {
    if (conMute) return n;
    if (pagerCapture) { for (size_t i = 0; i < n; i++) pagerBuf += (char)buf[i]; return n; }
    if (conCaptureActive) {
      for (size_t i = 0; i < n && conCapture.length() < CON_CAPTURE_MAX; i++) conCapture += (char)buf[i];
    }
    return conEcho ? Serial.write(buf, n) : n;
  }
};
ConsoleOut Con;

// ============================================================================
// UNREACHABLE-GATEWAY GUARD (v74)
// Every UDP send makes the W5500 look up the next hop's MAC address (ARP).
// If nothing answers -- almost always a wrong static IP, netmask or gateway
// for the site, e.g. after a web flash reset the board to 192.168.1.73 --
// each send blocks ~1.6 s (200 ms x 8 ARP retries). With heartbeat, audio
// keepalive and GPIO all sending, loop() froze for ~5 s per pass: console
// and mode button barely responded. Now the first send that fails that way
// pauses ALL outbound traffic to the peer (UDP, DCN dialing, DNS lookups)
// for GW_PAUSE_MS, then one send probes again. A misconfigured board costs
// ~1.6 s every 10 s instead of continuously, and says what's wrong (console,
// //status, //net, display).
// Declared this early because serviceDisplay() reads it.
// ============================================================================
bool gwUnreachable = false;
bool gwEverOk = false;             // at least one send went through since boot
unsigned long gwBadSinceMs = 0;
unsigned long gwPauseUntilMs = 0;
uint32_t gwFailedSends = 0;
const unsigned long GW_PAUSE_MS = 10000;
const unsigned long GW_BLOCK_MS = 800; // an ARP failure blocks ~1600 ms; a normal send takes a few ms

// ============================================================================
// DATA RATE ACCOUNTING (v76) -- //bitrate. The W5500 keeps no traffic
// counters of its own, so every packet this firmware sends or reads is
// counted here, at four levels:
//   payload  -- the UDP/TCP payload bytes this firmware hands over
//   IP       -- payload + UDP/IP headers (28 B) or TCP/IP headers (40 B)
//   Ethernet -- IP + 14 B MAC header + 4 B FCS, padded to the 64 B minimum
//   wire     -- Ethernet + 8 B preamble + 12 B inter-frame gap (line occupancy)
// Exact for UDP. DCN (TCP) is an estimate: one segment per write/read batch,
// and the W5500's own ACKs and retransmissions are invisible to firmware.
// Declared this early because udpSendToPeer() counts into it.
// ============================================================================
#define BR_AUDIO 0
#define BR_HB    1
#define BR_GPIO  2
#define BR_DCN   3
#define BR_COUNT 4
const uint32_t BR_UDP_HDR = 28;   // IPv4 20 + UDP 8
const uint32_t BR_TCP_HDR = 40;   // IPv4 20 + TCP 20 (no options)
const uint32_t BR_ETH_HDR = 18;   // MAC 14 + FCS 4
const uint32_t BR_ETH_MIN = 64;   // minimum Ethernet frame, incl. FCS
const uint32_t BR_WIRE_EXTRA = 20; // preamble/SFD 8 + inter-frame gap 12
// Cumulative counters since boot or //bitrate,reset. Index [0] = sent, [1] = received.
// v82: 64-bit, so the since-boot averages stay right on long runs (32-bit
// wrapped after ~4 GB, about 16 h of two-way PCM).
uint64_t brPkts[2][BR_COUNT];
uint64_t brPayload[2][BR_COUNT];
uint64_t brIp[2][BR_COUNT];
uint64_t brEth[2][BR_COUNT];
// Last completed 1-second window (deltas) and its exact length.
uint32_t brWinPkts[2][BR_COUNT];
uint32_t brWinPayload[2][BR_COUNT];
uint32_t brWinIp[2][BR_COUNT];
uint32_t brWinEth[2][BR_COUNT];
uint64_t brSnapPkts[2][BR_COUNT];
uint64_t brSnapPayload[2][BR_COUNT];
uint64_t brSnapIp[2][BR_COUNT];
uint64_t brSnapEth[2][BR_COUNT];
unsigned long brWinMs = 0;        // length of the last window (0 = none completed yet)
// v81: DATA RATE display page. brWinSeq counts completed 1-second windows,
// so the page redraws once per new figure. brVolBytes is the total IP-level
// data in and out since boot or //bitrate,reset -- 64-bit and built from the
// per-window deltas, so it doesn't wrap the way the 32-bit counters above do
// (those wrap after ~4 GB, about 16 h of two-way PCM).
uint32_t brWinSeq = 0;
uint32_t lastRateDrawSeq = 0xFFFFFFFF;
uint64_t brVolBytes = 0;

// v83: audio level meter. Peak sample size and clipped samples, collected
// as audio passes and rolled over once a second with the //bitrate window.
//   Input  = local audio after the ADC (includes //inputlevel and //rxlevel),
//            before the filters -- what the analog input is actually giving.
//   Output = audio about to go to the DAC (after the output filters), before
//            //txlevel, which the codec applies after this point.
// Input is only measured while it's being captured: PTT held, or the LEVELS /
// SCOPE IN page showing, or //levels,on.
int32_t lvlInPeakCur = 0, lvlOutPeakCur = 0;
uint32_t lvlInClipCur = 0, lvlOutClipCur = 0;
bool lvlInSeenCur = false, lvlOutSeenCur = false;
int32_t lvlInPeak = 0, lvlOutPeak = 0;      // last completed second
uint32_t lvlInClip = 0, lvlOutClip = 0;
bool lvlInSeen = false, lvlOutSeen = false;
bool levelsLive = false;                    // //levels,on
int64_t lvlInSumCur = 0;                    // v89: input DC offset (mean), before the filters
uint32_t lvlInCntCur = 0;
float lvlInDcPct = 0.0f;                    // last completed second, % of full scale
const int16_t LVL_CLIP_THRESHOLD = 32500;   // within ~0.07 dB of full scale

// v83: //looptest packet marker and length (see //looptest further down).
const uint8_t ECHO_MARK = 0xE0;
const int ECHO_LEN = 11;
unsigned long brWinStartMs = 0;
unsigned long brResetMs = 0;      // when the cumulative counters were last cleared
bool brLiveEnabled = false;       // //bitrate,on -- one line per second on the console
bool brEverReset = false;         // //bitrate,reset used since boot

// ============================================================================
// FAULT LOG (v65) -- optional rolling RAM log of audio glitches and the
// link events around them. //faultlog,on starts recording, //faultlog,off
// stops, //faultlog dumps oldest -> newest, //faultlog,clear empties it.
// Off by default, not persisted, cleared by reboot.
// Repeats of the same fault within FAULT_COALESCE_MS fold into one record
// with a count, so a burst (e.g. 20 concealed frames) costs one slot.
// Declared this early because functions throughout the file record into
// it, and globals aren't hoisted by Arduino's prototype generation.
// ============================================================================
#define FAULT_UNDERRUN      1  // stream paused mid-transmission (value = gap ms between packets)
#define FAULT_CONCEALED     2  // packet lost, silence substituted (value = seq)
#define FAULT_LATE_RESYNC   3  // run of too-late packets forced a resync
#define FAULT_JUMP_RESYNC   4  // sequence jumped >= buffer size (value = jump)
#define FAULT_TRIM          5  // frame dropped to trim excess latency
#define FAULT_I2S_SHORT     6  // I2S output short write (value = bytes on first pass)
#define FAULT_LOOP_STALL    7  // loop() iteration over FAULT_STALL_MS (value = ms, detail = slowest fn)
#define FAULT_ETH_DOWN      8
#define FAULT_ETH_UP        9
#define FAULT_PEER_LOST     10 // heartbeat timed out
#define FAULT_PEER_OK       11
#define FAULT_DHCP          12 // DHCP renew/rebind event (value = Ethernet.maintain() code)
#define FAULT_DNS_FAIL      13 // //remoteip hostname lookup failed (value = DNSClient code)
#define FAULT_PEER_ADDR     14 // //remoteip hostname resolved to a new address (value = the IP)
#define FAULT_DAC_DRY       15 // v74: DAC queue ran out (estimate; value = ms of silence played)
#define FAULT_GW_DOWN       16 // v74: next hop stopped answering ARP (value = ms the send blocked)
#define FAULT_GW_OK         17 // v74: next hop answering again

const int FAULT_LOG_SIZE = 128;
const unsigned long FAULT_COALESCE_MS = 250;
const unsigned long FAULT_STALL_MS = 40; // jitter cushion is ~60ms; 40+ is worth recording

struct FaultRecord {
  uint32_t firstMs;
  uint32_t lastMs;
  uint32_t value;
  uint16_t count;
  uint8_t type;
  const char* detail; // optional static string (e.g. function name), may be nullptr
};
FaultRecord faultLog[FAULT_LOG_SIZE];
int faultLogHead = 0;        // next slot to write
int faultLogCount = 0;       // valid records (<= FAULT_LOG_SIZE)
uint32_t faultLogOverwritten = 0;
bool faultLogEnabled = false;

// ============================================================================
// ===== SECLINK CORE BEGIN ===================================================
// roip_seclink.h (SecLink v1), pasted here so the sketch builds on its own
// (v93) -- no header file to carry into each new Rev folder. Same code as
// roip-hub src/roip_seclink.h (mbedTLS backend only); change both together.
// Arranged types first, functions after, because Arduino inserts its
// auto-generated prototypes just ahead of the first function in the file
// (see the note at faultLogAdd()), and those prototypes need these types.
// ============================================================================
#define RSL_BACKEND_MBEDTLS
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define RSL_VERSION        1
#define RSL_KEY_LEN        32
#define RSL_KID_LEN        8
#define RSL_NONCE_LEN      16
#define RSL_MAGIC          0xE5     /* first byte of every secure packet */
#define RSL_HDR            10
#define RSL_TAG            16
#define RSL_OVERHEAD       (RSL_HDR + RSL_TAG)   /* 26 bytes per packet */
#define RSL_MAX_PAYLOAD    1400
#define RSL_TCP_MAX_PAYLOAD 512
#define RSL_PBKDF2_ROUNDS  4096
#define RSL_MIN_PASS_LEN   12

/* channels */
enum { RSL_CH_AUDIO = 0, RSL_CH_HB = 1, RSL_CH_GPIO = 2, RSL_CH_DCN = 3, RSL_CH_SER2 = 4, RSL_NCH = 5 };
/* levels / suites */
enum { RSL_LVL_NONE = 0, RSL_LVL_AUTH = 1, RSL_LVL_ENC = 2 };
/* roles in HELLO / ACCEPT */
enum { RSL_ROLE_BOX = 1, RSL_ROLE_HUB = 2 };
/* handshake message types */
enum { RSL_MSG_HELLO = 1, RSL_MSG_ACCEPT = 2, RSL_MSG_CONFIRM = 3, RSL_MSG_REJECT = 4 };
#define RSL_LEN_HELLO    44
#define RSL_LEN_ACCEPT   60
#define RSL_LEN_CONFIRM  40
#define RSL_LEN_REJECT   12
#define RSL_MSG_HEAD     6     /* "RSL1" + type + version: enough to know the length */
/* REJECT result codes */
enum { RSL_OK = 0, RSL_R_KEY_MISMATCH = 1, RSL_R_ENC_NOT_PERMITTED = 2, RSL_R_BAD_PROOF = 3,
       RSL_R_VERSION = 4, RSL_R_BUSY = 5 };
/* HELLO flags */
#define RSL_F_BACKUP     0x01  /* the sender is on its backup (site #2) */
/* rsl_open() errors */
enum { RSL_E_FORMAT = -1, RSL_E_EPOCH = -2, RSL_E_REPLAY = -3, RSL_E_TAG = -4, RSL_E_NOSESS = -5, RSL_E_SPACE = -6 };

void rsl_random(uint8_t *buf, size_t len);   /* supplied by the includer */

#include <mbedtls/md.h>
#include <mbedtls/gcm.h>

typedef struct {
    uint8_t lk[RSL_KEY_LEN];
    uint8_t kid[RSL_KID_LEN];
    int valid;
} rsl_key_t;

typedef struct {
    int up;
    uint8_t initiator;          /* 1 = we dialed (we send i2r) */
    uint8_t level;              /* RSL_LVL_AUTH / RSL_LVL_ENC */
    uint16_t epoch;
    uint8_t ktx[32], krx[32];
    uint64_t txctr[RSL_NCH];
    uint64_t rxtop[RSL_NCH];    /* highest counter accepted + 1 (0 = none yet) */
    uint64_t rxmask[RSL_NCH];   /* bit i = counter (rxtop-1-i) seen */
    uint32_t n_ok, n_tag, n_replay, n_fmt;
} rsl_sess_t;

typedef struct {
    uint8_t hello[RSL_LEN_HELLO];
    uint8_t accept[RSL_LEN_ACCEPT];
    uint8_t ni[16], nr[16];
} rsl_hs_t;

typedef struct {
    uint8_t role, level, flags, fw;
    uint8_t boxid[6];
    uint8_t kid[RSL_KID_LEN];
} rsl_hello_t;

typedef struct {
    uint8_t buf[2 + RSL_TCP_MAX_PAYLOAD + RSL_OVERHEAD];
    int have;
} rsl_rx_t;

enum { RSL_HS_IDLE = 0, RSL_HS_WAIT_ACCEPT, RSL_HS_WAIT_HELLO, RSL_HS_WAIT_CONFIRM, RSL_HS_DONE, RSL_HS_FAILED };

typedef struct {
    uint8_t state;          /* RSL_HS_* */
    uint8_t initiator;
    uint8_t in[64];         /* the message being gathered */
    int have;
    rsl_hs_t hs;
    rsl_hello_t hello;      /* responder: the HELLO received */
    int key_idx;            /* which of the caller's keys matched / was used */
    int level;
    uint16_t epoch;
    int peer_role, peer_fw;
    int result;             /* why it failed: RSL_R_* from a REJECT we got or sent */
    int rejected_by_peer;   /* 1 = the other end sent REJECT */
    uint32_t start_ms;
} rsl_eng_t;

// ---- SecLink functions ------------------------------------------------------
// (This comment gap keeps the auto-generated prototypes, inserted just above
// the first function below, clear of the type declarations above.)
//
static inline const char *rsl_result_name(int r) {
    switch (r) {
    case RSL_OK: return "OK";
    case RSL_R_KEY_MISMATCH: return "KEY_MISMATCH";
    case RSL_R_ENC_NOT_PERMITTED: return "ENC_NOT_PERMITTED";
    case RSL_R_BAD_PROOF: return "BAD_PROOF";
    case RSL_R_VERSION: return "VERSION";
    case RSL_R_BUSY: return "BUSY";
    default: return "UNKNOWN";
    }
}
static inline const char *rsl_level_name(int l) {
    return l == RSL_LVL_ENC ? "ENCRYPT" : (l == RSL_LVL_AUTH ? "AUTH" : "NONE");
}

/* ------------------------------------------------------------------------ */
/* Crypto backend (mbedTLS): HMAC-SHA256 and AES-256-GCM                   */
/* ------------------------------------------------------------------------ */
static inline void rsl_hmac(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t out[32]) {
    mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, klen, msg, mlen, out);
}
static inline int rsl_gcm(int enc, const uint8_t key[32], const uint8_t iv[12], const uint8_t *aad, size_t alen,
                          const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[16]) {
    /* ESP-IDF's AES-GCM port rejects a NULL input/output even when the length
     * is 0 ("esp-aes-gcm: No input supplied"); AUTH packets pass NULL, 0. */
    static const uint8_t rsl_gcm_none = 0;
    uint8_t rsl_gcm_sink;
    if (!in) in = &rsl_gcm_none;
    if (!out) out = &rsl_gcm_sink;
    mbedtls_gcm_context g;
    mbedtls_gcm_init(&g);
    int rc = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (rc == 0) {
        if (enc) rc = mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, len, iv, 12, aad, alen, in, out, 16, tag);
        else rc = mbedtls_gcm_auth_decrypt(&g, len, iv, 12, aad, alen, tag, 16, in, out);
    }
    mbedtls_gcm_free(&g);
    return rc == 0 ? 0 : -1;
}

/* constant-time compare */
static inline int rsl_ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
    return d == 0;
}

/* HMAC over a label followed by up to three byte strings */
static inline void rsl_hmac_parts(const uint8_t key[32], const char *label,
                                  const uint8_t *a, size_t al, const uint8_t *b, size_t bl,
                                  const uint8_t *c, size_t cl, uint8_t out[32]) {
    uint8_t m[16 + RSL_LEN_HELLO + RSL_LEN_ACCEPT + 64];
    size_t n = 0, ll = strlen(label);
    if (ll + al + bl + cl > sizeof(m)) { memset(out, 0, 32); return; }
    memcpy(m + n, label, ll); n += ll;
    if (al) { memcpy(m + n, a, al); n += al; }
    if (bl) { memcpy(m + n, b, bl); n += bl; }
    if (cl) { memcpy(m + n, c, cl); n += cl; }
    rsl_hmac(key, 32, m, n, out);
    memset(m, 0, sizeof(m));
}

/* ------------------------------------------------------------------------ */
/* Link key                                                                  */
/* ------------------------------------------------------------------------ */
/* PBKDF2-HMAC-SHA256, one 32-byte block. */
static inline void rsl_pbkdf2(const uint8_t *pw, size_t pwlen, const uint8_t *salt, size_t slen,
                              uint32_t rounds, uint8_t out[32]) {
    uint8_t u[32], t[32], s[64];
    size_t n = slen < 60 ? slen : 60;
    memcpy(s, salt, n);
    s[n] = 0; s[n + 1] = 0; s[n + 2] = 0; s[n + 3] = 1;   /* block index 1 */
    rsl_hmac(pw, pwlen, s, n + 4, u);
    memcpy(t, u, 32);
    for (uint32_t i = 1; i < rounds; i++) {
        rsl_hmac(pw, pwlen, u, 32, u);
        for (int j = 0; j < 32; j++) t[j] ^= u[j];
    }
    memcpy(out, t, 32);
    memset(u, 0, sizeof(u)); memset(t, 0, sizeof(t));
}

static inline void rsl_key_derive(rsl_key_t *k, const char *pass) {
    memset(k, 0, sizeof(*k));
    if (!pass || !pass[0]) return;
    const char *salt = "ROIP-SECLINK-1";
    rsl_pbkdf2((const uint8_t *)pass, strlen(pass), (const uint8_t *)salt, strlen(salt), RSL_PBKDF2_ROUNDS, k->lk);
    uint8_t h[32];
    rsl_hmac(k->lk, 32, (const uint8_t *)"key-id", 6, h);
    memcpy(k->kid, h, RSL_KID_LEN);
    k->valid = 1;
}

/* Fingerprint for display: the key ID as "1A2B-3C4D-5E6F-7A8B" (safe to show). */
static inline void rsl_fingerprint(const rsl_key_t *k, char out[20]) {
    static const char hx[] = "0123456789ABCDEF";
    int o = 0;
    for (int i = 0; i < 8; i++) {
        if (i && !(i & 1)) out[o++] = '-';
        out[o++] = hx[k->kid[i] >> 4];
        out[o++] = hx[k->kid[i] & 15];
    }
    out[o] = 0;
}

/* A new random key string: 16 characters from a 32-letter alphabet (no 0/O/1/I),
 * in groups of 4: "K7QM-4XRA-9PZN-HT3W" (80 bits). */
static inline void rsl_genkey(char out[20]) {
    static const char al[] = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    uint8_t r[16];
    rsl_random(r, sizeof(r));
    int o = 0;
    for (int i = 0; i < 16; i++) {
        if (i && !(i % 4)) out[o++] = '-';
        out[o++] = al[r[i] & 31];
    }
    out[o] = 0;
    memset(r, 0, sizeof(r));
}

/* ------------------------------------------------------------------------ */
/* Session                                                                   */
/* ------------------------------------------------------------------------ */
static inline void rsl_sess_clear(rsl_sess_t *s) { memset(s, 0, sizeof(*s)); }

/* Session keys from the two nonces and the epoch. */
static inline void rsl_sess_start(rsl_sess_t *s, const rsl_key_t *k, const uint8_t ni[16], const uint8_t nr[16],
                                  uint16_t epoch, int initiator, int level) {
    uint8_t e[2] = { (uint8_t)(epoch >> 8), (uint8_t)epoch };
    uint8_t ki2r[32], kr2i[32];
    rsl_sess_clear(s);
    rsl_hmac_parts(k->lk, "i2r", ni, 16, nr, 16, e, 2, ki2r);
    rsl_hmac_parts(k->lk, "r2i", ni, 16, nr, 16, e, 2, kr2i);
    memcpy(s->ktx, initiator ? ki2r : kr2i, 32);
    memcpy(s->krx, initiator ? kr2i : ki2r, 32);
    memset(ki2r, 0, 32); memset(kr2i, 0, 32);
    s->initiator = (uint8_t)(initiator ? 1 : 0);
    s->level = (uint8_t)level;
    s->epoch = epoch;
    s->up = 1;
}

static inline void rsl_nonce(uint8_t iv[12], int ch, int dir, uint16_t epoch, uint64_t ctr) {
    iv[0] = (uint8_t)ch; iv[1] = (uint8_t)dir;
    iv[2] = (uint8_t)(epoch >> 8); iv[3] = (uint8_t)epoch;
    for (int i = 0; i < 6; i++) iv[4 + i] = (uint8_t)(ctr >> (8 * (5 - i)));
    iv[10] = 0; iv[11] = 0;
}

/* Seal one payload for channel ch. Returns the packet length, or a negative error. */
static inline int rsl_seal(rsl_sess_t *s, int ch, const uint8_t *in, int len, uint8_t *out, int outmax) {
    if (!s || !s->up) return RSL_E_NOSESS;
    if (ch < 0 || ch >= RSL_NCH || len < 0 || len > RSL_MAX_PAYLOAD) return RSL_E_FORMAT;
    if (len + RSL_OVERHEAD > outmax) return RSL_E_SPACE;
    uint64_t ctr = s->txctr[ch]++;
    int dir = s->initiator ? 0 : 1;
    out[0] = RSL_MAGIC;
    out[1] = s->level;
    out[2] = (uint8_t)ch;
    out[3] = (uint8_t)s->epoch;
    for (int i = 0; i < 6; i++) out[4 + i] = (uint8_t)(ctr >> (8 * (5 - i)));
    uint8_t iv[12];
    rsl_nonce(iv, ch, dir, s->epoch, ctr);
    if (s->level == RSL_LVL_ENC) {
        if (rsl_gcm(1, s->ktx, iv, out, RSL_HDR, in, (size_t)len, out + RSL_HDR, out + RSL_HDR + len)) return RSL_E_FORMAT;
    } else {
        if (in != out + RSL_HDR) memmove(out + RSL_HDR, in, (size_t)len);
        if (rsl_gcm(1, s->ktx, iv, out, RSL_HDR + (size_t)len, NULL, 0, NULL, out + RSL_HDR + len)) return RSL_E_FORMAT;
    }
    return len + RSL_OVERHEAD;
}

/* Header fields of a sealed packet, without checking it. */
static inline int rsl_peek(const uint8_t *in, int len, int *ch, uint8_t *epoch_lo) {
    if (len < RSL_OVERHEAD || in[0] != RSL_MAGIC || (in[1] != RSL_LVL_AUTH && in[1] != RSL_LVL_ENC) || in[2] >= RSL_NCH)
        return RSL_E_FORMAT;
    if (ch) *ch = in[2];
    if (epoch_lo) *epoch_lo = in[3];
    return 0;
}

/* Open one packet. want_ch: the channel it must be (-1 = any). strict: TCP
 * (counters must rise by exactly one). Returns the payload length (payload
 * written to out), or a negative error. The packet is only counted as seen
 * once its tag has verified. */
static inline int rsl_open(rsl_sess_t *s, int want_ch, const uint8_t *in, int len, uint8_t *out, int outmax, int strict) {
    int ch;
    uint8_t elo;
    if (!s || !s->up) return RSL_E_NOSESS;
    if (rsl_peek(in, len, &ch, &elo)) { s->n_fmt++; return RSL_E_FORMAT; }
    if (want_ch >= 0 && ch != want_ch) { s->n_fmt++; return RSL_E_FORMAT; }
    if (in[1] != s->level) { s->n_fmt++; return RSL_E_FORMAT; }
    if (elo != (uint8_t)s->epoch) return RSL_E_EPOCH;
    int plen = len - RSL_OVERHEAD;
    if (plen > outmax) return RSL_E_SPACE;
    uint64_t ctr = 0;
    for (int i = 0; i < 6; i++) ctr = (ctr << 8) | in[4 + i];
    /* replay window */
    if (strict) {
        if (ctr != s->rxtop[ch]) { s->n_replay++; return RSL_E_REPLAY; }
    } else if (s->rxtop[ch] && ctr < s->rxtop[ch]) {
        uint64_t back = s->rxtop[ch] - 1 - ctr;
        if (back >= 64 || (s->rxmask[ch] >> back) & 1) { s->n_replay++; return RSL_E_REPLAY; }
    }
    uint8_t iv[12], tag[16];
    int dir = s->initiator ? 1 : 0;   /* what the other end sends */
    rsl_nonce(iv, ch, dir, s->epoch, ctr);
    memcpy(tag, in + len - RSL_TAG, 16);
    int rc;
    if (s->level == RSL_LVL_ENC) {
        rc = rsl_gcm(0, s->krx, iv, in, RSL_HDR, in + RSL_HDR, (size_t)plen, out, tag);
    } else {
        rc = rsl_gcm(0, s->krx, iv, in, RSL_HDR + (size_t)plen, NULL, 0, NULL, tag);
        if (rc == 0 && plen) memmove(out, in + RSL_HDR, (size_t)plen);
    }
    if (rc) { s->n_tag++; return RSL_E_TAG; }
    /* accepted: update the window */
    if (ctr >= s->rxtop[ch]) {
        uint64_t shift = ctr + 1 - s->rxtop[ch];
        s->rxmask[ch] = shift >= 64 ? 0 : (s->rxmask[ch] << shift);
        s->rxmask[ch] |= 1;
        s->rxtop[ch] = ctr + 1;
    } else {
        s->rxmask[ch] |= (uint64_t)1 << (s->rxtop[ch] - 1 - ctr);
    }
    s->n_ok++;
    return plen;
}

/* ------------------------------------------------------------------------ */
/* Handshake messages (sent at the start of the DCN / serial-2 TCP stream)   */
/* ------------------------------------------------------------------------ */
static inline void rsl_head(uint8_t *m, int type) {
    m[0] = 'R'; m[1] = 'S'; m[2] = 'L'; m[3] = '1'; m[4] = (uint8_t)type; m[5] = RSL_VERSION;
}
/* Length of a handshake message from its first 6 bytes; 0 = not one. */
static inline int rsl_msg_len(const uint8_t *m) {
    if (m[0] != 'R' || m[1] != 'S' || m[2] != 'L' || m[3] != '1') return 0;
    switch (m[4]) {
    case RSL_MSG_HELLO: return RSL_LEN_HELLO;
    case RSL_MSG_ACCEPT: return RSL_LEN_ACCEPT;
    case RSL_MSG_CONFIRM: return RSL_LEN_CONFIRM;
    case RSL_MSG_REJECT: return RSL_LEN_REJECT;
    default: return 0;
    }
}

/* Initiator: build HELLO (kept in hs for the proofs). */
static inline void rsl_make_hello(rsl_hs_t *hs, const rsl_key_t *k, int role, int level, int flags, int fw,
                                  const uint8_t boxid[6]) {
    uint8_t *m = hs->hello;
    memset(hs, 0, sizeof(*hs));
    rsl_head(m, RSL_MSG_HELLO);
    m[6] = (uint8_t)role; m[7] = (uint8_t)level; m[8] = (uint8_t)flags; m[9] = (uint8_t)fw;
    memcpy(m + 10, boxid, 6);
    memcpy(m + 16, k->kid, 8);
    rsl_random(hs->ni, 16);
    memcpy(m + 24, hs->ni, 16);
    /* 40-43 zero */
}

/* Responder: parse a HELLO. Returns 0, or RSL_R_VERSION. */
static inline int rsl_parse_hello(rsl_hs_t *hs, const uint8_t *m, rsl_hello_t *h) {
    memset(hs, 0, sizeof(*hs));
    if (rsl_msg_len(m) != RSL_LEN_HELLO || m[4] != RSL_MSG_HELLO) return RSL_R_VERSION;
    if (m[5] != RSL_VERSION) return RSL_R_VERSION;
    memcpy(hs->hello, m, RSL_LEN_HELLO);
    h->role = m[6]; h->level = m[7]; h->flags = m[8]; h->fw = m[9];
    memcpy(h->boxid, m + 10, 6);
    memcpy(h->kid, m + 16, 8);
    memcpy(hs->ni, m + 24, 16);
    if (h->level != RSL_LVL_AUTH && h->level != RSL_LVL_ENC) return RSL_R_VERSION;
    return 0;
}

/* Responder: the level to agree on, or -1 = refuse (ENC_NOT_PERMITTED). */
static inline int rsl_agree_level(int requested, int my_min, int my_max) {
    int lv = requested > my_min ? requested : my_min;
    return lv > my_max ? -1 : lv;
}

/* Responder: build ACCEPT. */
static inline void rsl_make_accept(rsl_hs_t *hs, const rsl_key_t *k, int role, int level, int fw, uint16_t epoch) {
    uint8_t *m = hs->accept;
    rsl_head(m, RSL_MSG_ACCEPT);
    m[6] = (uint8_t)role; m[7] = (uint8_t)level; m[8] = RSL_OK; m[9] = (uint8_t)fw;
    m[10] = (uint8_t)(epoch >> 8); m[11] = (uint8_t)epoch;
    rsl_random(hs->nr, 16);
    memcpy(m + 12, hs->nr, 16);
    rsl_hmac_parts(k->lk, "R", hs->hello, RSL_LEN_HELLO, m, 28, NULL, 0, m + 28);
}

static inline void rsl_make_reject(uint8_t m[RSL_LEN_REJECT], int role, int result) {
    memset(m, 0, RSL_LEN_REJECT);
    rsl_head(m, RSL_MSG_REJECT);
    m[6] = (uint8_t)role; m[7] = 0; m[8] = (uint8_t)result;
}

/* Initiator: check ACCEPT. Returns 0 (fills role/level/epoch) or RSL_R_BAD_PROOF / RSL_R_VERSION. */
static inline int rsl_check_accept(rsl_hs_t *hs, const rsl_key_t *k, const uint8_t *m,
                                   int *role, int *level, int *fw, uint16_t *epoch) {
    if (rsl_msg_len(m) != RSL_LEN_ACCEPT || m[4] != RSL_MSG_ACCEPT || m[5] != RSL_VERSION) return RSL_R_VERSION;
    uint8_t p[32];
    rsl_hmac_parts(k->lk, "R", hs->hello, RSL_LEN_HELLO, m, 28, NULL, 0, p);
    if (!rsl_ct_eq(p, m + 28, 32)) return RSL_R_BAD_PROOF;
    if (m[7] != RSL_LVL_AUTH && m[7] != RSL_LVL_ENC) return RSL_R_VERSION;
    memcpy(hs->accept, m, RSL_LEN_ACCEPT);
    memcpy(hs->nr, m + 12, 16);
    if (role) *role = m[6];
    if (level) *level = m[7];
    if (fw) *fw = m[9];
    if (epoch) *epoch = (uint16_t)((m[10] << 8) | m[11]);
    return 0;
}

/* Initiator: build CONFIRM (after a good ACCEPT). */
static inline void rsl_make_confirm(const rsl_hs_t *hs, const rsl_key_t *k, uint8_t m[RSL_LEN_CONFIRM]) {
    memset(m, 0, RSL_LEN_CONFIRM);
    rsl_head(m, RSL_MSG_CONFIRM);
    rsl_hmac_parts(k->lk, "I", hs->hello, RSL_LEN_HELLO, hs->accept, RSL_LEN_ACCEPT, NULL, 0, m + 8);
}

/* Responder: check CONFIRM. Returns 0 or RSL_R_BAD_PROOF. */
static inline int rsl_check_confirm(const rsl_hs_t *hs, const rsl_key_t *k, const uint8_t *m) {
    if (rsl_msg_len(m) != RSL_LEN_CONFIRM || m[4] != RSL_MSG_CONFIRM) return RSL_R_BAD_PROOF;
    uint8_t p[32];
    rsl_hmac_parts(k->lk, "I", hs->hello, RSL_LEN_HELLO, hs->accept, RSL_LEN_ACCEPT, NULL, 0, p);
    return rsl_ct_eq(p, m + 8, 32) ? 0 : RSL_R_BAD_PROOF;
}

/* ------------------------------------------------------------------------ */
/* TCP record reassembly: [len hi][len lo][sealed packet]                    */
/* ------------------------------------------------------------------------ */
/* Feed bytes; returns the number of input bytes consumed. When a full record
 * is buffered, *ready is set to its packet length (the packet starts at
 * r->buf + 2); call rsl_rx_done() after handling it. A bad length makes
 * *ready = -1 (close the connection). */
static inline int rsl_rx_feed(rsl_rx_t *r, const uint8_t *in, int n, int *ready) {
    int used = 0;
    *ready = 0;
    while (used < n) {
        if (r->have < 2) { r->buf[r->have++] = in[used++]; continue; }
        int need = (r->buf[0] << 8) | r->buf[1];
        if (need < RSL_OVERHEAD || need > RSL_TCP_MAX_PAYLOAD + RSL_OVERHEAD) { *ready = -1; return used; }
        int want = 2 + need - r->have;
        int take = (n - used) < want ? (n - used) : want;
        memcpy(r->buf + r->have, in + used, (size_t)take);
        r->have += take; used += take;
        if (r->have == 2 + need) { *ready = need; return used; }
    }
    return used;
}
static inline void rsl_rx_done(rsl_rx_t *r) { r->have = 0; }

/* Seal a TCP record into out (2 length bytes + packet). Returns its length or < 0. */
static inline int rsl_seal_record(rsl_sess_t *s, int ch, const uint8_t *in, int len, uint8_t *out, int outmax) {
    if (len > RSL_TCP_MAX_PAYLOAD) return RSL_E_FORMAT;
    int n = rsl_seal(s, ch, in, len, out + 2, outmax - 2);
    if (n < 0) return n;
    out[0] = (uint8_t)(n >> 8); out[1] = (uint8_t)n;
    return n + 2;
}

/* ------------------------------------------------------------------------ */
/* Handshake message assembly from a TCP byte stream                         */
/* ------------------------------------------------------------------------ */
/* Gather bytes into one handshake message. Returns its length once complete
 * (message in e->in; reset e->have to 0 after handling it), 0 = need more,
 * -1 = not a handshake message (an old peer, or garbage). *used = bytes taken. */
static inline int rsl_eng_take(rsl_eng_t *e, const uint8_t *in, int n, int *used) {
    int u = 0;
    *used = 0;
    while (u < n) {
        if (e->have < RSL_MSG_HEAD) {
            e->in[e->have++] = in[u++];
            if (e->have == RSL_MSG_HEAD && rsl_msg_len(e->in) == 0) { *used = u; return -1; }
            continue;
        }
        int need = rsl_msg_len(e->in);
        if (need <= e->have || need > (int)sizeof(e->in)) { *used = u; return -1; }
        int take = need - e->have;
        if (take > n - u) take = n - u;
        memcpy(e->in + e->have, in + u, (size_t)take);
        e->have += take; u += take;
        if (e->have == need) { *used = u; return need; }
    }
    *used = u;
    if (e->have >= RSL_MSG_HEAD && e->have == rsl_msg_len(e->in)) return e->have;
    return 0;
}
// ===== SECLINK CORE END =====================================================
// ============================================================================

// faultLogAdd() -- records one fault, or folds it into the newest record
// when it's the same type and arrived within FAULT_COALESCE_MS of that
// record's last occurrence (count++, value = max seen, lastMs updated).
// When the ring is full the oldest record is overwritten and
// faultLogOverwritten counts how many were lost, so a dump can say so.
// Safe to call from anywhere in loop(); a no-op while logging is off.
//
// (This explanatory block also deliberately separates the function from
// the FaultRecord struct/globals above: Arduino's build inserts the
// sketch's auto-generated function prototypes just ahead of the FIRST
// function definition in the file, which is this one, and a ctags line
// mapping that's off by a few lines must land in comments, never inside
// the struct. Keep this gap if the code above is ever edited.)
//
void faultLogAdd(uint8_t type, uint32_t value, const char* detail) {
  if (!faultLogEnabled) return;
  uint32_t now = millis();
  if (faultLogCount > 0) {
    FaultRecord &last = faultLog[(faultLogHead + FAULT_LOG_SIZE - 1) % FAULT_LOG_SIZE];
    if (last.type == type && (now - last.lastMs) < FAULT_COALESCE_MS && last.count < 65535) {
      last.count++;
      last.lastMs = now;
      if (value > last.value) last.value = value;
      return;
    }
  }
  FaultRecord &r = faultLog[faultLogHead];
  r.firstMs = now;
  r.lastMs = now;
  r.value = value;
  r.count = 1;
  r.type = type;
  r.detail = detail;
  faultLogHead = (faultLogHead + 1) % FAULT_LOG_SIZE;
  if (faultLogCount < FAULT_LOG_SIZE) faultLogCount++;
  else faultLogOverwritten++;
}

// ============================================================================
// FIRMWARE VERSION — manually bumped, not build-system generated. Update
// this string whenever meaningful firmware changes are made so //version
// is actually useful for field diagnostics on deployed units.
// ============================================================================

// Short version number shown on the boot splash screen. Bump together
// with FIRMWARE_VERSION below.
#define FW_VERSION_NUM "105"

const char* FIRMWARE_VERSION = "ROIP_Device_Rev1_firstpass — 2026-12-04 (v105, FIRMWARE screen on the display during a network update (connecting, downloading with a progress bar, written and checked, rebooting, failed, on trial with the link countdown, confirmed, rolled back); //version is one line, //version,all the whole history; v104, the firmware marker SRSFWID is now really in the .bin (v103's was dropped by the linker because nothing read it, so the cockpit and the board refused v103 images); //fwstatus shows it as id=; v103, firmware update over the network: //fwupdate fetches the new firmware from the roip-cockpit server over Ethernet into the other app slot, checks its product marker and SHA-256, boots it on trial and goes back to the old firmware by itself if the link doesn't come up; settings are never touched; //fwstatus, //fwcancel, //fwconfirm, //fwrollback, //partitions; //export and //import back up and restore the settings; v102, //get: every setting the hub's Remote administration page reads, one key=value per line, read-only, allowed from the hub; //opusframe, //opusfec and //jitter allowed from the hub too; v101, help and config by topic: //help lists the topics, //help,<topic> one section, //help,all everything; //config lists the topics, //config,<topic> one section, //config,all (or //net) the whole page; //levelin and //levelout replace //rxlevel and //txlevel (the old names still work); PL filter explained in //help,filters and //plfilter shows its state; version number fixed (v100 still showed v99); v100, PL filter on the output too: //plfilter,out|in|both,on|off, plain //plfilter,on|off is still the input, output filter off by default; v99, hub command channel: roip-hub 3.81+ runs allowed console commands on the board over the authenticated heartbeat link, no //setaddr needed; v98, idle DAC mute //idlemute: the ES8311 DAC is muted after 1.5 s with nothing to play and unmuted on the first sound or COR_OUTPUT, I2S keeps running; v97, serial link keepalive on channels 1 and 2 (empty sealed record after 2 s idle, link closed and redialed after ~6.5 s of silence once the other end sends them; roip-hub 3.75), Serial 1/2 show down on STATUS while Ethernet is unplugged, //lowtraffic on by default, //displaykey off by default, //displaykey,full prints the link key on the console; v96, port questions in //setup: audio, heartbeat, GPIO, remote/local TCP and serial 2, the others follow a changed audio port; v95, STATUS page (was STARTUP CHECK) is the normal page from boot on and stays up to date, //displaykey,on|off to hide the key fingerprint on the display (on by default, saved), SECURITY page in the small 5x7 font so the whole key fingerprint fits; v94, STARTUP CHECK page shown at power-up (Ethernet, link, authentication, encryption, audio, serial 1, serial 2, GPIO; ALL SYSTEMS UP then SUMMARY after 2 s), SECURITY page (authentication and encryption on and working, key fingerprint, packets verified/failed); v93, self-contained: the secure-link core is built into the sketch, no roip_seclink.h file needed, GCM fix moved into rsl_gcm(); v92, GCM fix for the ESP32: secure links work with AUTH (tag-only) packets and empty payloads, no more esp-aes-gcm \"No input supplied\"; v91, secure links: every link authenticated with a key derived from //setpassword (never sent), optional encryption //encrypt, //genkey, //security, //legacy for the transition, failover checks site #1 with a full handshake, //remoteip2 host:port; v90, PL filter //plfilter (steep 230 Hz high-pass on the input), failover to remote site #2 //failover //remoteip2 //setpassword2, defaults u-law / input de-emphasis / output pre-emphasis, //help pages 20 lines; v89, DC offset removed from the input: ES8311 ADC high-pass on and a 10 Hz software DC blocker, DC offset in //levels; v88, next-generation board: MCP23017 I/O expander at 0x20 drives the Network/Link/Traffic and GPIO LEDs and reads the 8-way DIP switch (shown in //config); v87, low idle traffic //lowtraffic (GPIO state carried in the heartbeat, slower GPIO refresh, audio keepalive and serial keepalive, intervals advertised so the remote scales its timeouts), serial channel 2 to the hub //serial2 with //serialports and //serialroute; v86, serial (DCN) link recovers from a stale connection: remote's view in the heartbeat, a new password-checked connection replaces the old one, faster redial; v85, Opus 20 ms packets //opusframe and FEC //opusfec, lost-packet recovery; v84, follows the remote's address from the password-checked serial link and its NAT ports, adaptive jitter buffer //jitter; v83, //looptest, LINK CHECK and LEVELS pages, //levels, audio and codec in //setup and Wi-Fi setup, Wi-Fi QR code; v82, //linktest, //report, public-address check, DCN keepalive, watchdog and restart reason; v81, DATA RATE display page: out/in meters, total rate and data volume; v80, //ping internet test, DCN /FFTT: command processor and //setaddr; v79, //info and //status give a plain one-line-per-item summary, //status,detail the full table; v78: emphasis set per path: //audioin,flat|pre|de and //audioout,flat|pre|de (replaces //audiomode, //deemph, //preemph); v76: 750us software emphasis, 300 Hz high-pass, 3 kHz low-pass, //bitrate)";

// ============================================================================
// PIN MAP — verified against schematic netlist (unchanged from bring-up skeleton)
// ============================================================================

#define PIN_WIZ_CS      4
#define PIN_WIZ_SCK     10
#define PIN_WIZ_MISO    2
#define PIN_WIZ_MOSI    1
#define PIN_WIZ_RST     5
#define PIN_WIZ_INT     7

#define PIN_I2C_SDA     8
#define PIN_I2C_SCL     9
#define PIN_I2S_MCLK    6
#define PIN_I2S_BCLK    14
#define PIN_I2S_WS      12
#define PIN_I2S_DOUT    11
#define PIN_I2S_DIN     13
#define ES8311_I2C_ADDR 0x18

// PTT_INPUT: external device (on J3 pin4) pulls this LOW via U3
// (ULN2803A, two-stage: I2->O2 feeds I3->O3) to request "start sending
// mic audio to the network peer." This is an INPUT the ESP32 reads —
// NOT an output it drives. Idles HIGH (R31 provides external pull-up).
#define PIN_PTT_INPUT   16

// COR_OUTPUT: ESP32 drives this HIGH to assert "audio is coming in from
// the network peer" — U3 (I1->O1) inverts/sinks it, pulling J3 pin2 to
// GND as an active-low COR indication to whatever's connected there.
// This is an OUTPUT the ESP32 drives — NOT an input it reads.
#define PIN_COR_OUTPUT  15

#define PIN_DCN_IN      18
#define PIN_DCN_OUT     17
#define PIN_485_DIR     42

#define PIN_LED_STATUS  39
#define PIN_LED_LINK    40
#define PIN_LED_STATE1  21    // physical pin 23 — drives D4 and D23 in parallel (verified
                               // against netlist); connection-status LED, heartbeat-driven
#define PIN_MODE_BTN    41

// General-purpose logic pass-through: each end's output follows the
// OTHER end's corresponding input (in1->remote out1, in2->remote out2),
// same independent per-box signal model as PTT_INPUT/COR_OUTPUT. Pin
// mapping verified against the schematic netlist directly. Confirmed on
// the final schematic: GPIO_IN_1/2 are direct GPIO with a pull-up to
// 3.3V (R47/R48, active-low, same convention as PTT_INPUT). GPIO_OUT_1/2
// route through U3 (ULN2803A) — the SAME buffer stage as COR_OUTPUT —
// so they're active-HIGH at the ESP32 pin (opposite of what a naive
// direct-GPIO assumption would suggest), sinking through U3 to drive
// both an external connector pin and a local LED indicator.
#define PIN_GPIO_IN_1   38  // physical pin 31
#define PIN_GPIO_IN_2   3   // physical pin 15
#define PIN_GPIO_OUT_1  48  // physical pin 25
#define PIN_GPIO_OUT_2  47  // physical pin 24

// ============================================================================
// NETWORK CONFIG
// ============================================================================

// MAC address: derived by default from the ESP32's own factory-unique
// efuse ID, so units are unique out of the box with zero configuration —
// the W5500 has no MAC of its own (unlike WiFi chips), so *something*
// has to assign one, and a hardcoded value shared across every unit
// would collide the moment two of them land on the same LAN. Overridable
// via //mac for sites with MAC-based network policies. Either way, a
// change only takes effect on next reboot (re-doing Ethernet.begin()
// live mid-operation is riskier than just asking for a reboot).
byte macAddress[6];
bool macIsOverridden = false;

void deriveDefaultMac(byte* out) {
  // getEfuseMac() returns the 6 factory MAC bytes with the FIRST byte in
  // the lowest 8 bits: bytes 0-2 are Espressif's OUI (identical on every
  // chip), bytes 3-5 are the per-chip unique part. v62 and earlier used
  // bytes 0-4, dropping byte 5 -- two boards from the same batch came up
  // with identical MACs (confirmed on the bench, v63 fix). Keep all three
  // unique bytes; drop OUI byte 0 in favor of the locally-administered bit.
  uint64_t id = ESP.getEfuseMac();
  out[0] = 0x02;               // locally administered, unicast
  out[1] = (id >> 8)  & 0xFF;  // OUI byte 1
  out[2] = (id >> 16) & 0xFF;  // OUI byte 2
  out[3] = (id >> 24) & 0xFF;  // unique
  out[4] = (id >> 32) & 0xFF;  // unique
  out[5] = (id >> 40) & 0xFF;  // unique -- the byte v62 and earlier dropped
}

bool parseMacString(const String &s, byte* out) {
  int start = 0;
  for (int i = 0; i < 6; i++) {
    int colonPos = s.indexOf(':', start);
    String byteStr;
    if (i < 5) {
      if (colonPos < 0) return false;
      byteStr = s.substring(start, colonPos);
      start = colonPos + 1;
    } else {
      byteStr = s.substring(start);
    }
    if (byteStr.length() != 2) return false;
    char buf[3];
    byteStr.toCharArray(buf, 3);
    char* endPtr;
    long val = strtol(buf, &endPtr, 16);
    if (*endPtr != '\0' || val < 0 || val > 255) return false;
    out[i] = (byte)val;
  }
  return true;
}

// Static IP fallback (used when DHCP fails) or primary config (when DHCP
// is disabled). Defaults are placeholders with the same collision risk
// the old hardcoded MAC had if left unchanged across multiple units on
// the same segment — configure per-site via //staticip///netmask///gateway
// if you're not relying on DHCP.
IPAddress staticIP(192, 168, 1, 73); // v71: was .200 -- matches the //setup default
IPAddress staticNetmask(255, 255, 255, 0);
IPAddress staticGateway(192, 168, 1, 1);
bool useDhcp = false; // v71: factory default is static (192.168.1.73); was DHCP

// Boot-time Ethernet wait: setupEthernet() used to call Ethernet.begin()
// with the library's own default DHCP timeout (60s/4000ms), blocking
// EVERYTHING downstream in setup() -- I2S, codec, Opus, DCN UART,
// display, all three UDP sockets, and the DCN TCP server -- until DHCP
// either succeeded or timed out. With no cable/link at boot, the whole
// board sat dead (display never even got past "SRS booting...") for the
// full timeout, every single boot. Bounded to ETH_BOOT_TIMEOUT_MS so the
// rest of setup() always runs promptly and the device comes up fully
// functional (audio, DCN, GPIO) even with Ethernet down; Ethernet keeps
// retrying quietly in the background afterward -- see
// serviceEthernetRetry() in loop().
// v66: restored to the v64 values. (v65 briefly shortened these to
// 8000/2000; reverted because ~30s also covers a managed switch port
// still in spanning-tree listening/learning after link-up -- with 8s a
// board on such a port would give up and sit on its static fallback.)
// Note the Ethernet library reuses these timeouts for later lease
// renewals; serviceDhcpMaintain() only renews while audio is idle.
const unsigned long ETH_BOOT_TIMEOUT_MS = 30000;
const unsigned long ETH_BOOT_RESPONSE_TIMEOUT_MS = 4000;
// Background retries use a much shorter per-attempt timeout so a retry
// (only ever attempted while link is down) can't stall the 10ms audio
// pipeline for long.
const unsigned long ETH_RETRY_TIMEOUT_MS = 2000;
const unsigned long ETH_RETRY_RESPONSE_TIMEOUT_MS = 1000;
const unsigned long ETH_RETRY_INTERVAL_MS = 30000;
unsigned long lastEthRetryMs = 0;
// DHCP-upgrade attempts (link up, sitting on the static fallback) BLOCK
// loop() for up to ETH_RETRY_TIMEOUT_MS -- the Ethernet library's DHCP
// client has no non-blocking mode. v63 and earlier retried every 30s,
// which on a network with no DHCP server froze audio/COR/DCN for ~2s
// every 30s on each board (confirmed in a bench log: [STALL]
// serviceEthernetRetry took 2053ms). Now an upgrade attempt only happens
// when the cable is (re)plugged, or otherwise at most this often, and
// never while audio is flowing in either direction.
const unsigned long DHCP_UPGRADE_INTERVAL_MS = 600000; // 10 min
const unsigned long DHCP_UPGRADE_AUDIO_IDLE_MS = 2000; // no audio in either direction for this long
const unsigned long DHCP_LONG_AUDIO_MS = 1800000;      // v74: renew anyway after 30 min of nonstop audio
unsigned long lastDhcpUpgradeMs = 0;
bool dhcpUpgradePending = false; // set on a link down->up edge
bool ethLinkWasUp = false;
// True only after a DHCP request has actually succeeded (set in
// attemptEthernetConnect()). False under static config, and false when
// DHCP was attempted but failed/fell back -- see serviceDhcpMaintain().
bool dhcpLeaseActive = false;

// Remote site IP/port are runtime-configurable over the USB console
// (see //remoteip and //remoteport below) and persisted in NVS. IP
// starts unconfigured (0.0.0.0) until set — see the outbound-dial guard
// in serviceDcnConnection().
IPAddress peerIP(0, 0, 0, 0);
// v67: //remoteip may be a hostname (e.g. a dynamic DNS name). peerHost
// holds it ("" = an IP address was given); peerIP is then the address it
// last resolved to, and stays 0.0.0.0 -- so nothing is sent -- until the
// first successful lookup. See serviceDnsResolve().
String peerHost = "";
unsigned long lastDnsAttemptMs = 0;
unsigned long lastDnsSuccessMs = 0;
bool dnsEverResolved = false;
bool dnsResolveNow = false;      // set by //remoteip or //connect to look up on the next pass
// //dns override (0.0.0.0 = automatic: the DHCP-supplied server, or the gateway under static config)
IPAddress staticDns(0, 0, 0, 0);
const uint16_t DCN_DEFAULT_REMOTE_PORT = 7303; // v67: was 14646
uint16_t dcnRemotePort = DCN_DEFAULT_REMOTE_PORT;

const uint16_t AUDIO_DEFAULT_UDP_PORT = 7300; // v67: was 5004
uint16_t audioUdpPort = AUDIO_DEFAULT_UDP_PORT;

// Dedicated link-liveness heartbeat — deliberately separate from both
// the audio UDP stream and the DCN TCP bridge, so "is the peer there"
// doesn't depend on DCN auth succeeding or on PTT/COR ever being active.
// Unauthenticated by design (informational only, doesn't gate anything
// else) — see the design discussion notes.
const uint16_t HEARTBEAT_DEFAULT_UDP_PORT = 7301; // v67: was 5006
uint16_t heartbeatUdpPort = HEARTBEAT_DEFAULT_UDP_PORT;
const uint32_t HEARTBEAT_SEND_INTERVAL_DEFAULT_MS = 1000;
uint32_t heartbeatSendIntervalMs = HEARTBEAT_SEND_INTERVAL_DEFAULT_MS;
const uint32_t HEARTBEAT_TIMEOUT_DEFAULT_MS = 3000; // ~3 missed beats' worth of margin
uint32_t heartbeatTimeoutMs = HEARTBEAT_TIMEOUT_DEFAULT_MS;
// 'H','B' prefix kept for backward compatibility with anything that
// still just checks the first 2 bytes; byte 3 (added here) carries our
// measured incoming loss percentage, piggybacked on infrastructure that
// already exists rather than adding a new channel just for this.
const uint8_t HEARTBEAT_MARKER[2] = { 'H', 'B' };

// GPIO pass-through channel — dedicated UDP port, same reasoning as the
// heartbeat: independent of audio/DCN, sent on every state change plus a
// periodic refresh so a single lost packet doesn't leave an output stuck.
// If nothing's heard from the peer for a while (real link loss, not just
// one dropped packet), outputs fail safe back to idle rather than hold
// whatever state they were last told — flagged in case you'd rather have
// them hold last-known-state indefinitely instead.
const uint16_t GPIO_DEFAULT_UDP_PORT = 7302; // v67: was 5007
uint16_t gpioUdpPort = GPIO_DEFAULT_UDP_PORT;
EthernetUDP gpioUdp;
// v72: refresh 500 -> 150 ms, so even a lost change AND its repeats are
// corrected within 150 ms. Still tiny traffic (3-byte payload, ~7 pkt/s).
const uint32_t GPIO_REFRESH_INTERVAL_MS = 150;
const uint32_t GPIO_TIMEOUT_MS = 2000; // ~13 missed refreshes' worth of margin before failing safe
// v72: each state change is sent immediately, then repeated at these
// offsets after the change, so one lost packet doesn't cost a refresh
// interval. Adds nothing in the normal case -- the first copy is unchanged.
// v87: two more repeats (150, 400 ms) while the slow refresh is in use.
const uint8_t GPIO_CHANGE_REPEAT_COUNT = 4;
const unsigned long GPIO_CHANGE_REPEAT_MS[GPIO_CHANGE_REPEAT_COUNT] = { 20, 50, 150, 400 };
// v72 packet: byte 0 = state (unchanged, so older firmware still reads it),
// bytes 1-2 = change sequence number (MSB first). The number only advances
// on a real state change; repeats and refreshes carry the same number. The
// receiver ignores anything older than what it has already applied, so a
// delayed packet can't briefly flip an output back to an old state.
uint16_t gpioTxSeq = 0;
uint8_t gpioSeqState = 0xFF;          // state that gpioTxSeq belongs to
unsigned long gpioChangeMs = 0;
uint8_t gpioRepeatIdx = GPIO_CHANGE_REPEAT_COUNT; // == count: no repeats pending
uint16_t gpioRxSeq = 0;
bool gpioRxSeqValid = false;
uint32_t gpioStaleDropped = 0;        // older-than-applied packets ignored
unsigned long lastGpioSentMs = 0;
uint8_t lastGpioSentState = 0xFF; // forces a send on the very first loop
unsigned long lastGpioRxMs = 0;
bool gpioIn1Active = false;  // this end's own inputs, active = pulled low
bool gpioIn2Active = false;
bool gpioOut1Active = false; // this end's outputs, driven by the PEER's in1/in2
bool gpioOut2Active = false;
// v71: GPIO force for bench testing (//localgpio1/2, //remotegpio1/2,
// //gpiorelease). -1 = not forced, 0 = forced off, 1 = forced on. Not
// saved -- a reboot clears every force.
//   gpioOutForce[n]: holds THIS board's output n, ignoring the peer.
//   gpioInForce[n]:  replaces THIS board's input n in what's sent to the
//                    peer, which drives the PEER's output n.
int8_t gpioOutForce[2] = { -1, -1 };
int8_t gpioInForce[2] = { -1, -1 };
bool gpioPeerOut1 = false; // what the peer last asked our outputs to be
bool gpioPeerOut2 = false;

// This node's own DCN TCP listening port. Runtime-configurable via
// //localport, persisted in NVS. Note: rebinding to a new port at
// runtime relies on EthernetServer::begin(port) being callable again
// after the server's already started — true for the standard Arduino
// Ethernet library (2.0+), but confirm against whichever Ethernet
// library you're actually building against.
const uint16_t DCN_DEFAULT_LOCAL_PORT = 7303; // v67: was 14646
uint16_t dcnLocalPort = DCN_DEFAULT_LOCAL_PORT;

EthernetUDP audioUdp;
EthernetUDP heartbeatUdp;

unsigned long lastHeartbeatSentMs = 0;
unsigned long lastHeartbeatRxMs = 0;

// v72: byte 4 of each heartbeat says which of OUR channels the sender is
// currently receiving, so each board can show both directions of every
// channel (see printLinkStatus()). Older firmware sends 3 bytes; then
// peerHearsValid stays false and the peer-side column shows "unknown".
#define HEARS_HEARTBEAT 0x01
#define HEARS_AUDIO     0x02
#define HEARS_GPIO      0x04
// v86: set by the sender when its DCN serial link is connected and
// authenticated. Lets each board see a connection that's only alive on
// its own side (see dcnCheckStale()). Older firmware never sets it, so
// it's only acted on when the remote reports v86 or later.
#define HEARS_DCN       0x08
// v87: set by the sender when its serial channel 2 link is connected.
#define HEARS_SER2      0x10
uint8_t peerHearsFlags = 0;

// ============================================================================
// LOW IDLE TRAFFIC (v87) -- //lowtraffic
// With no audio, a board used to send about 8 packets a second: a heartbeat
// every 1 s, a GPIO refresh every 150 ms, an audio keepalive every 2 s, and a
// TCP keepalive on the serial link every 10 s. Almost all of it was the GPIO
// refresh. Every packet costs at least a 64-byte Ethernet frame, so the way
// to save is fewer packets, not smaller ones.
//
// v87 heartbeats carry the GPIO input state and its change number (so each
// heartbeat is also a GPIO refresh), and say how often this board sends
// heartbeats, GPIO refreshes and audio keepalives. A v87 board (or roip-hub
// 3.30) scales its timeouts to what the other end says, so the refreshes can
// be slow without anything timing out:
//   //gpiorefresh,ms   GPIO packets with no change (150 = before v87). A change
//                      still goes at once, repeated at 20, 50, 150 and 400 ms.
//                      The slow refresh only keeps the GPIO port open through
//                      routers; the heartbeat carries the state every second.
//   //audioka,ms       audio keepalive (2000 = before v87; under ~25 s keeps a
//                      router's UDP mapping open)
//   //dcnkeepalive,s   TCP keepalive on the serial links (10 = before v87)
// These slower values are used only while the remote says it understands
// them (v87+, roip-hub 3.30+); with older firmware the board sends at the
// old rates. //hbinterval is not changed by any of this except
// //lowtraffic,max, which sets it to 2 s (link loss is then noticed after
// about 7 s instead of 3 s).
// Heartbeat bytes 15-24 (v87+; older firmware ignores bytes past 15):
//   15     capability flags (HB_CAP_*)
//   16     the sender's GPIO input state (as in a GPIO packet's byte 0)
//   17-18  its GPIO change number (MSB first)
//   19-20  the sender's heartbeat interval, 10 ms units
//   21-22  its GPIO refresh interval, 10 ms units
//   23-24  its audio keepalive interval, 10 ms units
// ============================================================================
#define HB_LEN_V87 25
#define HB_CAP_GPIO       0x01  // my heartbeats carry my GPIO state, and I read yours
#define HB_CAP_LOWTRAFFIC 0x02  // I scale my timeouts to the intervals you advertise
#define HB_CAP_SER2       0x04  // I report serial channel 2 in HEARS_SER2
#define HB_CAP_CMD        0x08  // v99: I run hub commands ("CM" packets on the heartbeat channel)
const uint32_t GPIO_REFRESH_LOW_MS = 20000;
const uint32_t AUDIO_KA_LOW_MS = 15000;
const uint8_t DCN_KA_LOW_S = 30;
uint32_t gpioRefreshMs = GPIO_REFRESH_LOW_MS;   // //gpiorefresh  (v97: //lowtraffic,on by default)
uint32_t audioKaMs = AUDIO_KA_LOW_MS;           // //audioka
uint8_t dcnKaSec = DCN_KA_LOW_S;                // //dcnkeepalive
uint8_t peerCaps = 0;              // from the remote's heartbeat (0 = older firmware)
uint32_t peerHbIntervalMs = 0;     // what the remote advertises (0 = not known)
uint32_t peerGpioRefreshMs = 0;
uint32_t peerAudioKaMs = 0;
unsigned long lowTrafficArmedMs = 0; // when a heartbeat first told the remote our slow intervals
unsigned long lastGpioPortRxMs = 0;  // GPIO packets on the GPIO port itself (not via heartbeat)

// ============================================================================
// SERIAL CHANNEL 2 (v87) -- //serial2, //serialports, //serialroute
// A second serial channel to the hub, on its own TCP connection, so a board
// can carry DCN station-control data (channel 1, transparent) and repeater
// controller status (channel 2) at the same time.
//   //serialports,1   Rev 1 board: one UART (IO17 TX / IO18 RX, RS-485).
//                     //serialroute,1|2 says which channel it serves.
//   //serialports,2   next-generation board: channel 1 on IO17/IO18 and
//                     channel 2 on its own UART, IO39 TX (pin 32) / IO40 RX
//                     (pin 33). On those boards IO39/IO40 aren't the Status
//                     and Link LEDs any more, so this firmware leaves them
//                     alone. Takes effect after //reboot.
//   //serial2,on|off  dial the hub's serial channel 2 port (//serial2port,
//                     default 7304) with the board password and bridge the
//                     channel-2 UART to it. The hub decides what the data is
//                     (serial2_mode = status: the Repeaters page).
//   //serial2baud,n   baud rate of whichever UART serves channel 2.
// Channel 2 only dials out (to the hub); it doesn't listen, so it uses one
// more W5500 socket, not two.
// ============================================================================
#define PIN_SER2_TX     39  // physical pin 32 on the next-generation board
#define PIN_SER2_RX     40  // physical pin 33
const uint16_t SER2_DEFAULT_PORT = 7304;
const uint32_t SER2_DEFAULT_BAUD = 9600;
uint8_t uartCount = 1;             // //serialports
uint8_t uartRoute = 1;             // //serialroute (one UART only)
bool ser2Enabled = false;          // //serial2
uint16_t ser2Port = SER2_DEFAULT_PORT;
uint32_t ser2Baud = SER2_DEFAULT_BAUD;
bool ser2Up = false;               // connected and password sent
bool ser2WasUp = false;
unsigned long ser2LastDialMs = 0;
unsigned long ser2SessionStartMs = 0;
unsigned long ser2LastActivityMs = 0;
unsigned long ser2PeerDownSinceMs = 0;
unsigned long ser2LastDropLogMs = 0;
uint32_t ser2DialFailures = 0;
uint32_t ser2BytesToNet = 0, ser2BytesFromNet = 0;
uint32_t ser2SessionToNet = 0, ser2SessionFromNet = 0;
uint32_t ser2Drops = 0;
bool ser2DialNow = false;
EthernetClient ser2Client;         // channel 2's connection to the hub (dial-out only)

// ============================================================================
// NEXT-GENERATION BOARD I/O EXPANDER (v88) -- MCP23017, I2C address 0x20
// (A0-A2 grounded), on the same I2C bus as the codec and display (IO8/IO9).
// Found at boot; if it's there, this is the next-generation board:
//   Port A, outputs (LEDs):
//     GPA0  not used
//     GPA1  NETWORK   live Ethernet port (the Rev 1 Status LED)
//     GPA2  LINK      connected to the other board or the hub (Rev 1 Link LED)
//     GPA3  TRAFFIC   blinks with traffic to/from it (Rev 1 Connect LED, IO21)
//     GPA4  GPIO 1 input    GPA5  GPIO 1 output
//     GPA6  GPIO 2 input    GPA7  GPIO 2 output
//   Port B, inputs: the 8-way configuration DIP switch, GPB0 = switch 1 ...
//     GPB7 = switch 8. A closed (ON) switch pulls the pin to ground, so it
//     reads 0; the firmware reports ON as 1. Silkscreen: switches 1-4 are
//     MODE (weights 1, 2, 4, 8) and 5-8 are ADDR (1, 2, 4, 8). They don't
//     do anything yet; //config shows them.
// With the expander present the LEDs are no longer driven on IO39/IO40
// (channel 2's UART there) or IO21, and //serialports defaults to 2.
// MCP_LED_ACTIVE_HIGH: true if a HIGH output lights the LED (the LED and
// its resistor go from the pin to ground); false if the pin sinks it.
// ============================================================================
#define MCP23017_ADDR        0x20
#define MCP_LED_ACTIVE_HIGH  true
#define MCP_REG_IODIRA  0x00
#define MCP_REG_IODIRB  0x01
#define MCP_REG_IPOLB   0x03
#define MCP_REG_GPPUB   0x0D
#define MCP_REG_GPIOB   0x13
#define MCP_REG_OLATA   0x14
enum { LED_NETWORK = 0, LED_LINK, LED_TRAFFIC, LED_GPIO_IN1, LED_GPIO_OUT1, LED_GPIO_IN2, LED_GPIO_OUT2, LED_COUNT };
bool mcpPresent = false;
uint8_t mcpLedBits = 0;        // the LEDs that should be lit (bit n = GPAn)
int16_t mcpLedWritten = -1;    // what OLATA holds (-1 = unknown)
uint32_t mcpI2cErrors = 0;
int16_t dipBootValue = -1;     // the DIP switch at boot (ON = 1), -1 = no expander
bool uartsExplicit = false;    // //serialports was set (else the expander decides)
bool peerHearsValid = false;

// v82: address check. Each heartbeat now also carries (bytes 4-14): the
// sender's firmware version, the address and port the sender sees OUR
// heartbeats arriving from, and the address the sender is sending to.
// Older firmware sends 4 bytes and ignores the extra ones.
IPAddress hbFromIP(0, 0, 0, 0);     // where the peer's heartbeats actually come from
uint16_t hbFromPort = 0;
uint8_t peerFwVersion = 0;          // 0 = unknown (peer older than v82)
IPAddress myPublicIP(0, 0, 0, 0);   // this site's address as the peer sees it
uint16_t myPublicPort = 0;
IPAddress peerSendsTo(0, 0, 0, 0);  // the address the peer sends to
bool peerAddrInfoValid = false;     // the three fields above are filled in

// v82: restart reason and watchdog. The loop task is watched: if loop()
// doesn't come round for WDT_TIMEOUT_MS the board restarts itself and the
// next boot reports "task watchdog". Long enough for the slowest legitimate
// blocking step (a DHCP renewal with no server can take up to 30 s).
const uint32_t WDT_TIMEOUT_MS = 60000;
esp_reset_reason_t bootResetReason = ESP_RST_UNKNOWN;
uint32_t unexpectedRestarts = 0;    // crashes, watchdogs and brownouts since //factoryreset

// v84: following the remote.
//  - Address: when the remote dials in on the DCN serial link and its
//    password is accepted, the address it came from is genuinely the remote.
//    If that differs from //remoteip (or its DNS name), audio, heartbeat and
//    GPIO follow it at once, until a reboot, a new //remoteip, or the DNS name
//    changing to something new. Nothing unauthenticated can move the address.
//  - Ports: when a stream's packets arrive from the remote's address with a
//    different source port (its router rewrote it), this board sends that
//    stream back to that port. Then only one site needs port forwards.
bool peerLearned = false;
IPAddress peerLearnedFrom(0, 0, 0, 0);   // what //remoteip / DNS gave when the address was learned
uint16_t learnedPort[3] = { 0, 0, 0 };   // audio, heartbeat, GPIO; 0 = use the configured port
unsigned long learnedPortMs[3] = { 0, 0, 0 };
const unsigned long LEARNED_PORT_TTL_MS = 60000;

// ============================================================================
// FAILOVER (v90)
//   //remoteip2,<ip or hostname>   remote site #2 (backup); //remoteip2,none clears it
//   //setpassword2,xxxx            password for site #2 (//setpassword2,same = use site #1's)
//   //failover,on|off              on by default; does nothing until //remoteip2 is set
//   //failover,tries,n             outbound dial attempts per site before switching (default 5)
//   //failover                     shows the state;  //failover,check checks site #1 now
//
// Logic:
//   - Always start on site #1 (//remoteip, //setpassword).
//   - A site counts as connected when its heartbeats arrive (audio works), or
//     the serial link to it has been up with its password accepted for 5 s.
//   - Not connected after foTriesPerSite dial attempts (about 30 s at the
//     normal redial pace), or after FO_MAX_SITE_MS with no dial possible
//     (e.g. a DNS name that won't resolve): switch to the other site, with
//     that site's password. Both down: keep alternating.
//   - Connected to site #1: stay there.
//   - Connected to site #2: every 5 minutes, check site #1 by dialing its
//     serial port with password #1. If the connection is accepted and still
//     open 1.5 s later, switch back to site #1 and keep that connection.
//   - Our own Ethernet down: no switching (it wouldn't help).
// Both sites use the same ports (//remoteport, //audioport, ...).
// ============================================================================
bool foEnabled = true;                    // //failover,on|off -- default on
String foSiteText[2] = { "", "" };        // as configured: [0] = //remoteip, [1] = //remoteip2
String foPass[2] = { "", "" };            // [0] = //setpassword, [1] = //setpassword2 ("" = same as #1)
uint16_t foSite2Port = 0;                 // v91: site #2 serial port from //remoteip2,host:port (0 = same as site #1)
int foPortOfs = 0;                        // v91: added to every remote port while on site #2 (its port block)
IPAddress foSiteIp[2];                    // last known address of each site (looked up if a hostname)
uint8_t foActive = 0;                     // 0 = site #1 (primary), 1 = site #2 (backup)
const uint8_t FO_TRIES_DEFAULT = 5;
uint8_t foTriesPerSite = FO_TRIES_DEFAULT;
uint8_t foTries = 0;                      // outbound dial attempts on the active site, not yet connected
unsigned long foSiteSinceMs = 0;          // start of the current attempt period on the active site
unsigned long foTargetHbMs = 0;           // last heartbeat from the active site's address
bool foSiteConnected = false;
unsigned long foLastProbeMs = 0;          // last check of site #1 while connected to site #2
unsigned long foLastSwitchMs = 0;
uint32_t foSwitches = 0;
const char* foLastSwitchWhy = "";
const unsigned long FO_PROBE_INTERVAL_MS = 300000;  // check site #1 every 5 minutes
const unsigned long FO_MAX_SITE_MS = 90000;          // switch even if no dial could be made
const unsigned long FO_STABLE_MS = 5000;             // serial link up this long = connected
const unsigned long FO_PROBE_HOLD_MS = 1500;         // probe connection must stay open this long
EthernetClient foProbe;
bool foProbeActive = false;
unsigned long foProbeStartMs = 0;

// v82: //report masks the link password in the //net section it includes.
bool conMaskPassword = false;
const unsigned long AUDIO_RX_ALIVE_MS = 5000; // peer sends audio or a keepalive at least every 2 s
const unsigned long LINK_REPORT_DELAY_MS = 10000; // automatic //status report this long after boot
unsigned long linkReportAtMs = 0;

// DCN bridge runs over TCP now (audio stays UDP — see prior notes on that
// trade-off). Since both ends run identical firmware, neither side is
// hard-configured as "the server" — each side listens AND periodically
// attempts an outbound connect, and whichever direction succeeds first
// wins. Once connected, dcnClient is used for both directions.
//
// dcnServer is a pointer, not a plain object: Ethernet library 2.0.2's
// EthernetServer::begin() takes no arguments and only binds to the port
// given at construction — there's no begin(port) to rebind an existing
// server to a new port at runtime. So changing the local port (via
// //localport) tears down and reconstructs the server object instead.
// See startDcnServer() below.
EthernetServer* dcnServer = nullptr;
EthernetClient dcnClient;

void startDcnServer(uint16_t port) {
  if (dcnServer) {
    delete dcnServer; // no clean "stop listening" call in this library version; best effort
  }
  dcnServer = new EthernetServer(port);
  dcnServer->begin();
}

// ============================================================================
// AUDIO / DMA CONFIG
// ============================================================================

const uint32_t SAMPLE_RATE = 16000;
const int SAMPLES_PER_PACKET = 160;        // 10ms @ 16kHz
static_assert(SAMPLES_PER_PACKET == OPUS_TASK_FRAME_SAMPLES,
  "OPUS_TASK_FRAME_SAMPLES (declared early, near the includes) must match SAMPLES_PER_PACKET");
int16_t txAudioBuf[SAMPLES_PER_PACKET];

// RX = mic-in audio captured locally (via ES8311 ADC), sent to the
// network peer whenever PTT_INPUT is active — controls ADC/PGA gain.
// TX = audio arriving from the network peer, played out locally (via
// ES8311 DAC) whenever it's received — controls DAC volume.
// Scale is 0-100 (%), runtime-configurable via //rxlevel and //txlevel,
// persisted in NVS. Default is mid-scale per your spec.
const uint8_t AUDIO_LEVEL_DEFAULT = 50;
uint8_t rxAudioLevel = AUDIO_LEVEL_DEFAULT;
uint8_t txAudioLevel = AUDIO_LEVEL_DEFAULT;
uint8_t micInputLevelDb = 0; // ES8311 PGA gain, //inputlevel command -- 0dB default means
                             // no change from the analog signal as it arrives at MIC1P/MIC1N,
                             // matching a board design with no external mic preamp/attenuation

// ============================================================================
// AUDIO FILTERS (v76, emphasis per path since v78) -- done in software on
// the ESP32-S3's single-precision FPU. The ES8311's own EQ stays bypassed.
// Each path has its own emphasis setting, plus one band-limiting filter.
// All saved in NVS.
//
//   Input path (audio in -> ADC -> network):
//     //audioin,flat   no emphasis
//     //audioin,de     de-emphasis (default since v90): for a discriminator (pre-emphasized audio)
//                      so flat audio goes to the network
//     //audioin,pre    pre-emphasis: for a flat source when the network
//                      stream is to carry pre-emphasized audio
//     //rxhpf,on|off   300 Hz high-pass, 4th-order Butterworth, ahead of the
//                      emphasis. Removes CTCSS/DCS and DC offset. Recommended
//                      with //audioin,de, which boosts sub-audible tones
//                      ~13 dB relative to 1 kHz.
//
//     //idlemute,on|off|<ms>  v98: mute the ES8311 DAC while there's nothing to
//                      play (no remote audio, COR_OUTPUT released, silent frames
//                      for <ms>, default 1500); unmutes on the first sound or
//                      COR. On by default, saved.
//
//     //plfilter,on|off  PL (CTCSS) filter, v90: steep high-pass, 8th-order
//                      elliptic, flat (0.25 dB ripple) above 230 Hz, at least
//                      60 dB down at 192.8 Hz and below. Runs after //rxhpf and
//                      ahead of the emphasis. Tones 203.5-225.7 Hz are
//                      reduced 48-4 dB; 233.6 Hz and up are in the passband.
//                      //plfilter,in|out|both,on|off picks the path (v100);
//                      plain //plfilter,on|off is the input.
//
//   Output path (network -> DAC -> audio out):
//     //plfilter,out,on|off  v100: the same PL filter on the output, first in
//                      the chain (ahead of the emphasis and the low-pass).
//     //audioout,flat  no emphasis
//     //audioout,pre   pre-emphasis (default since v90): for a modulator input
//     //audioout,de    de-emphasis: network audio is pre-emphasized and the
//                      equipment here wants flat audio
//     //txlpf,on|off   3 kHz low-pass, 4th-order Butterworth, after the
//                      emphasis. Keeps energy above the voice band off a
//                      modulator (splatter).
//
//   Scaling, so a full-scale signal can't be pushed into clipping in the
//   voice band:
//     de-emphasis  -6 dB/octave, unity at 1 kHz
//     pre-emphasis +6 dB/octave, unity at 3 kHz, so 1 kHz drops ~8.9 dB --
//                  raise //rxlevel (input) or //txlevel (output) to restore
//                  the level. The console prints the change when you switch.
//
//   //emphtc,us   time constant for all emphasis, default 750 us = the
//                 TIA-603 / land-mobile and amateur FM standard (6 dB/oct,
//                 300-3000 Hz). 75 us is the broadcast-FM value.
//
// Measured design response at 16 kHz, 750 us, re 1 kHz (ideal in brackets):
//   de-emphasis  300 Hz +9.0 (+8.9)   2 kHz -6.2 (-5.9)   3 kHz -10.4 (-9.4) dB
//   pre-emphasis 300 Hz -8.8 (-8.9)   2 kHz +5.7 (+5.9)   3 kHz  +8.9 (+9.4) dB
// -- within TIA-603's +1/-3 dB tolerance over 300-3000 Hz.
// 4th-order 300 Hz high-pass: 67 Hz -52 dB, 100 Hz -38 dB, 150 Hz -24 dB,
// 200 Hz -14 dB, 254 Hz -7 dB (top CTCSS tones are close to the voice band).
//
// Test tones (//tone, unkey beeps) are generated after the input filters,
// so they go out flat, and the receiving board's output filters treat them
// like any other audio.
// ============================================================================

#define EMPH_FLAT 0
#define EMPH_PRE  1
#define EMPH_DE   2
// v90: defaults de-emphasis in, pre-emphasis out (were flat). A board that
// already has these saved keeps its own settings.
const uint8_t AUDIO_IN_EMPH_DEFAULT = EMPH_DE;
const uint8_t AUDIO_OUT_EMPH_DEFAULT = EMPH_PRE;
uint8_t audioInEmph = AUDIO_IN_EMPH_DEFAULT;
uint8_t audioOutEmph = AUDIO_OUT_EMPH_DEFAULT;
bool rxHpfEnabled = false;
bool txLpfEnabled = false;
const uint16_t EMPH_TC_US_DEFAULT = 750;
uint16_t emphTcUs = EMPH_TC_US_DEFAULT;
const float PREEMPH_POLE_HZ = 5000.0f;  // limits pre-emphasis rise above the voice band (bilinear needs a finite pole)
const float RX_HPF_HZ = 300.0f;
const float TX_LPF_HZ = 3000.0f;
const float BW4_Q1 = 0.5411961f;       // 4th-order Butterworth = two biquads with these Qs
const float BW4_Q2 = 1.3065630f;

AfBiquad rxHpf[2];
AfFirstOrder rxEmph;                   // input emphasis (pre or de, per audioInEmph)
AfFirstOrder txEmph;                   // output emphasis (pre or de, per audioOutEmph)
AfBiquad txLpf[2];
float preemphGain1k = 1.0f;            // 1 kHz gain of pre-emphasis (unity at 3 kHz), for level hints

// v90: PL filter. Fixed coefficients for 16 kHz: elliptic high-pass, order 8,
// 0.25 dB passband ripple, 60 dB stopband, passband edge 230 Hz (scipy
// signal.ellip(8, 0.25, 60, 230, 'high', fs=16000), second-order sections).
// Checked in single precision: matches the ideal response within 0.1 dB and
// decays to zero after the input stops (no limit cycles).
// Response: 67 Hz -68 dB, 100 Hz -60, 192.8 Hz -60, 203.5 Hz -48, 210.7 Hz -32,
// 218.1 Hz -18, 225.7 Hz -4, 233.6 Hz -0.1, 300 Hz to 3 kHz within 0.25 dB.
bool plFilterEnabled = false;

// v98: IDLE DAC MUTE -- see the header. The ES8311's DAC mute bits (REG31 bits
// 6:5, DSMMUTE and DEMMUTE; ESP-ADF es8311_set_voice_mute uses the same) are
// set while there's nothing to play and cleared on the first frame with sound.
#define ES8311_REG_DAC_MUTE 0x31
#define ES8311_DAC_MUTE_BITS 0x60
const unsigned long IDLE_MUTE_HANG_DEFAULT_MS = 1500;
const int16_t IDLE_MUTE_THRESHOLD = 24;      // |sample| above this (about -63 dBFS) counts as sound
bool idleMuteEnabled = true;
unsigned long idleMuteHangMs = IDLE_MUTE_HANG_DEFAULT_MS;
bool dacMuted = false;                       // what REG31 holds now
unsigned long dacLastSoundMs = 0;            // last frame with sound (or COR_OUTPUT on)
uint32_t idleMuteCount = 0;                  // times muted since boot
const int PLF_SECTIONS = 4;
const float PLF_COEF[PLF_SECTIONS][5] = {   // b0, b1, b2, a1, a2 (a0 = 1)
  { 7.997758842e-01f, -1.599199984e+00f, 7.997758842e-01f, -1.709564266e+00f, 7.423084036e-01f },
  { 1.000000000e+00f, -1.997077733e+00f, 1.000000000e+00f, -1.923559198e+00f, 9.370046726e-01f },
  { 1.000000000e+00f, -1.994888741e+00f, 1.000000000e+00f, -1.972864435e+00f, 9.819508429e-01f },
  { 1.000000000e+00f, -1.993910693e+00f, 1.000000000e+00f, -1.987886835e+00f, 9.958849971e-01f },
};
AfBiquad plf[PLF_SECTIONS];
bool plFilterOutEnabled = false;            // v100: PL filter on the output path
AfBiquad plfOut[PLF_SECTIONS];              // v100: its own state, separate from the input's

// ============================================================================
// AUDIO PACKET FORMAT — every packet on the audio UDP channel now starts
// with an explicit type byte, replacing the old "guess the type from the
// packet size" scheme. That old scheme broke the moment payload size
// became variable (compressed codecs don't all produce the same number
// of bytes per frame), so this is a real protocol change, not a cosmetic
// one — both ends need this same firmware version to interoperate.
//
// Byte 0: packet type
// Types 0-2 (audio) continue: bytes 1-4 = uint32 sequence number (MSB
// first), byte 5+ = encoded payload. The sequence number is what makes
// the jitter buffer below possible — it's how the receiver detects loss,
// reordering, and duplicates.
// Types 3-4 (control) are just the one type byte, nothing else.
// ============================================================================

#define AUDIO_PKT_PCM        0
#define AUDIO_PKT_ADPCM      1
#define AUDIO_PKT_ULAW       2
#define AUDIO_PKT_KEEPALIVE  3
#define AUDIO_PKT_ENDMARKER  4
#define AUDIO_PKT_OPUS       5

const uint32_t AUDIO_KEEPALIVE_INTERVAL_MS = 2000;
unsigned long lastAudioKeepaliveSentMs = 0;
unsigned long lastAudioKeepaliveRxMs = 0;

// ============================================================================
// VOCODER SELECTION — what WE encode with when sending. The receiver
// always decodes based on the type byte in each packet, so mismatched
// settings between the two ends still work — they just won't be
// bandwidth-matched.
//   0 = PCM     ~256 kbps  (SAMPLES_PER_PACKET * 16-bit, no compression)
//   1 = ADPCM   ~64 kbps   (IMA ADPCM, 4:1, standard/well-established algorithm)
//   2 = u-law   ~128 kbps  (G.711 mu-law companding, 2:1, telephony-standard)
//   5 = Opus    24-64 kbps, adjustable — see OPUS INTEGRATION note below
//
// OPUS INTEGRATION — STATUS: protocol/plumbing done, codec calls NOT
// verified. This environment has no ESP32-S3 Xtensa toolchain or real
// hardware to link libopus against and confirm it actually builds and
// runs — the same reason Opus wasn't added in the earlier pass. What IS
// done and fully verified same as the rest of this file: the packet
// type, the encode/decode call sites, bitrate configuration, and all of
// the adaptive tier-switching logic below, none of which touch Opus
// internals directly. What's NOT verified: the actual opus_encode()/
// opus_decode() calls in opusEncodeBlock()/opusDecodeBlock() — correct
// against the real libopus C API, but unbuilt and untested. To finish
// this: add a real Opus library to the Arduino project (either vendor
// xiph/opus's C source as a library, or an existing ESP32 Arduino Opus
// port), confirm PGM_SAMPLES_PER_PACKET (160 @ 16kHz = 10ms) is
// accepted as a valid Opus frame size (it is, per the Opus spec — 10ms
// is one of the standard supported frame durations), then build and
// bench-test on real hardware before trusting it.
// ============================================================================

const uint8_t AUDIO_CODEC_DEFAULT = AUDIO_PKT_ULAW; // v90: was PCM (u-law: half the bandwidth, tone-safe)
uint8_t audioCodecMode = AUDIO_CODEC_DEFAULT;

// Opus bitrate, manually set or driven by the adaptive tier logic below.
// Tiers chosen to match your stated targets: 64kbps normal ceiling,
// 32-48kbps for a degraded link, all well within Opus wideband's
// "very good fidelity, 0-8kHz" range even at the low end — unlike
// ADPCM/mu-law, which are fixed-ratio and can't be dialed to a target
// bitrate at all.
const uint32_t OPUS_BITRATE_GOOD = 64000;
const uint32_t OPUS_BITRATE_DEGRADED = 48000;
const uint32_t OPUS_BITRATE_POOR = 32000;
uint32_t opusBitrate = OPUS_BITRATE_GOOD;

// v85: Opus packet length and forward error correction.
//  //opusframe,20 (default) sends one packet per 20 ms instead of per 10 ms:
//  half the packets, so half the 26.4 kbps header overhead -- e.g. 16 kbps
//  Opus goes from ~42 to ~29 kbps on the internet -- for 10 ms more delay.
//  It is used only while the remote's heartbeat says it runs v85 or later
//  (older firmware can only decode 10 ms packets); otherwise 10 ms is sent.
//  //opusfec,on (default) adds a low-rate copy of each packet to the next
//  one, so a single lost packet is rebuilt instead of becoming a gap. Opus
//  uses it in its speech (SILK) mode, i.e. at voice bitrates.
//  Receiving needs no setting: 10 ms and 20 ms packets both decode, and a
//  single missing packet is recovered from the next one (from its FEC data
//  if it has any, otherwise by Opus's own concealment).
uint8_t opusFrameMs = 20;
bool opusFec = true;

// AdaptiveTier enum itself now lives right after the #include block, near
// the top of the file — see the note there for why.
// Adaptive switching: off by default until Opus itself is verified
// working on real hardware — flipping this on without a working Opus
// path underneath it wouldn't do anything useful.
const bool ADAPTIVE_CODEC_DEFAULT = false;
bool adaptiveCodecEnabled = ADAPTIVE_CODEC_DEFAULT;

// ============================================================================
// JITTER BUFFER — smooths out network-arrival jitter and conceals lost
// packets, instead of writing each UDP packet straight to the DAC as it
// arrives (which is what earlier passes did). This is what's meant by
// "mature handling of real-world WAN conditions" — LAN-only links won't
// notice much difference, lossy/jittery WAN links should sound
// meaningfully better.
//
// How it works: each outbound audio-bearing packet (mic, tone, or the
// unkey sequence's silence) carries an incrementing sequence number.
// Incoming packets are placed into a small ring buffer by sequence
// number, not played immediately. Playout happens on its own steady
// 10ms clock, pulling the next expected sequence number out of the ring
// buffer each tick:
//   - in order, on time  -> plays normally
//   - arrived early/late but still in the window -> reordering handled,
//     since placement is by sequence number, not arrival order
//   - never arrived (lost) -> concealed with silence, not dead air with
//     a click, and not a repeated frame (avoids a robotic artifact)
//   - duplicate or too-late to use -> dropped
//   - a huge gap (e.g. link was down and came back) -> buffer resyncs
//     to the new sequence rather than trying to wait out an impossible gap
//
// JITTER_BUFFER_SLOTS / JITTER_TARGET_DEPTH are fixed constants for this
// pass rather than console-configurable — a reasonable next step if you
// want them field-tunable, but kept out of scope here to bound the change.
// ============================================================================

const int JITTER_BUFFER_SLOTS = 16;      // v84: 160 ms of room, so the target can grow to 100 ms (was 12)
                                          // based on v17 diagnostic counters: on-time packets were
                                          // being rejected as "too late" (jbPacketsDropped) at a high
                                          // rate even though board 1's capture was ~100% and packets
                                          // were genuinely arriving -- see note at JITTER_TARGET_DEPTH.
// v84: the target depth is now a variable. //jitter,auto (default) starts at
// 6 frames (60 ms, as before) and adds a frame each time two mid-stream
// underruns happen within a minute -- the network's jitter is bigger than the
// cushion -- up to 10 (100 ms). After 10 minutes with none it gives one back,
// down to 6, so a calm link keeps the original delay. //jitter,3-10 fixes it.
// A raise takes effect at the re-buffer the underrun has already started, so
// it adds no glitch of its own; a lowering is absorbed by the drift resampler.
uint32_t jbTarget = 6;                    // frames buffered before playout starts
const uint32_t JB_TARGET_AUTO_MIN = 6;
const uint32_t JB_TARGET_MAX = 10;
const uint32_t JB_TARGET_FIXED_MIN = 3;
uint8_t jbMode = 0;                       // 0 = auto, else a fixed target in frames (saved)
const unsigned long JB_RAISE_WINDOW_MS = 60000;
const unsigned long JB_LOWER_QUIET_MS = 600000;
unsigned long jbLastGlitchMs = 0;
unsigned long jbLastAdjustMs = 0;
uint32_t jbRaises = 0, jbLowers = 0;

// v63 jitter buffer policy (replaces the v-era "gentle catch-up", which
// compared each arrival against the PLAYOUT pointer and assumed diff was
// normally 1 -- in reality it's normally ~JITTER_TARGET_DEPTH, so it
// fired every ~300ms, threw away real frames, and drained the cushion to
// zero; confirmed in a v62 bench log: diff walking 5->4->3->2->0).
//   - Underrun (expected slot empty AND nothing buffered): play silence but
//     HOLD jbExpectedSeq and re-buffer to target depth. A late stream (e.g.
//     the sender stalled on a DCN-triggered display redraw) then just
//     costs a short gap instead of locking into the old failure mode:
//     playout racing ahead, every arrival rejected as "too late" forever
//     while silence plays (v62 log: concealed=78 dropped=78, diff stuck <0).
//   - Genuine loss (slot empty but LATER frames are buffered): conceal with
//     silence and advance, same as before.
//   - Safety net: JB_LATE_RESYNC_COUNT consecutive too-late arrivals force
//     a resync to the incoming stream.
//   - Latency trim: only when the buffer stays ABOVE target + margin for a
//     sustained period, drop one frame -- trims extra latency without ever
//     eating the cushion.
const uint32_t JB_LATE_RESYNC_COUNT = 5;
const uint32_t JB_TRIM_MARGIN = 3;
const unsigned long JB_TRIM_SUSTAIN_MS = 500;
// Re-buffer give-up: if buffering with a few frames held but nothing new
// has arrived for this long, the stream has ended -- play out what's held
// rather than leaving a stale tail to be played at the start of the NEXT
// transmission.
const unsigned long JB_BUFFER_DRAIN_MS = 80;
// Playout cadence: fixed 10ms steps (lastPlayoutMs += 10) instead of
// "lastPlayoutMs = now", which drifted slower than real time and never
// made up a stall. After a short loop() stall, playout writes the missed
// frames back-to-back on the next passes. Further behind than this,
// just resync the clock rather than flood the I2S DMA.
const unsigned long MAX_CADENCE_CATCHUP_FRAMES = 8;
// I2S DMA prime with silence at first playout, so a loop() stall up to
// about frames x 10 ms is absorbed by already-queued audio instead of
// underrunning the DAC. v74: a setting (//dacprime, 3-8, saved; default 3 =
// v73 behaviour). Each extra frame adds 10 ms of tolerance AND 10 ms of
// receive latency.
const uint8_t DAC_PRIME_DEFAULT = 3;
const uint8_t DAC_PRIME_MIN = 3;
const uint8_t DAC_PRIME_MAX = 8;
uint8_t dacPrimeFrames = DAC_PRIME_DEFAULT;
int8_t dacPrimeAdjust = 0; // pending live change from //dacprime: +n = queue n more frames, -n = skip n writes

// v74 timing statistics (//net DIAGNOSTICS, //timingreset). Read-only
// measurements: worst loop() pass and worst playout-tick lateness, since
// boot (or the last //timingreset) and over the last 1-2 minutes.
uint32_t tsLoopMaxBoot = 0;
const char* tsLoopMaxBootWhat = nullptr;
uint32_t tsLoopMaxCur = 0, tsLoopMaxPrev = 0;
uint32_t tsLateMaxBoot = 0;
uint32_t tsLateMaxCur = 0, tsLateMaxPrev = 0;
uint32_t tsDacStarveCount = 0;   // times the DAC queue (estimated) ran dry
// Running estimate of the audio queued in the I2S DMA: +10 ms per frame
// written, minus elapsed time (millis() and the DAC share one crystal).
long dacEstQueueMs = 0;
unsigned long dacEstAtMs = 0;
long tsDacQueueMinMs = -1;       // lowest estimate seen just before a write (-1 = none yet)
unsigned long tsMinuteStartMs = 0;
unsigned long tsResetMs = 0;     // when the since-boot figures were last cleared

// v74: hardware RS-485 direction control (//rs485hw,on|off, saved, applied
// at boot). Off = v73 behaviour: firmware raises PIN_485_DIR, writes, then
// waits in DcnSerial.flush() until the bytes are out (up to ~130 ms for
// 128 bytes at 9600 baud). On = the UART's RS-485 half-duplex mode drives
// PIN_485_DIR itself, so loop() never waits on the serial line.
bool rs485HwDir = false;     // saved setting
bool rs485HwActive = false;  // what this boot is actually running
const uint32_t FRAME_DURATION_MS = 10;  // matches SAMPLES_PER_PACKET / SAMPLE_RATE at current config

struct JitterSlot {
  bool valid;
  int16_t samples[SAMPLES_PER_PACKET];
};
JitterSlot jitterBuf[JITTER_BUFFER_SLOTS];

uint32_t txSeqNum = 0;          // outbound sequence counter, shared by every real-audio send
uint32_t jbExpectedSeq = 0;
// Gates the diagnostic logging that was added during audio debugging
// (PTT_INPUT transitions, Capture stats, Jitter buffer deltas) -- kept as
// a permanent, on-demand tool rather than ripped out, since it's cheap
// and proved useful for exactly this kind of issue. Default off so normal
// operation has a quiet console; //diag,on turns it back on. COR_OUTPUT
// asserted/released is NOT gated by this -- that's normal operational
// status, not debug instrumentation. Not persisted: resets to off on
// every boot.
bool diagVerbose = false;
// Independent toggles, both default ON (matching today's testing state)
// so existing behavior doesn't change until explicitly turned off:
//   //display,on|off      -- skip ALL display drawing/writing entirely
//                             (not just individual pages -- serviceDisplay()
//                             becomes a no-op), to rule display I2C/CPU/
//                             stack load in or out as a variable.
//   //instrumentation,on|off -- master gate for all the [STALL]/[PERIOD]/
//                             [DIAG] diagnostic prints added throughout
//                             today's investigation, separate from the
//                             pre-existing //diag (diagVerbose) feature.
//                             Serial printing itself has real cost (can
//                             block if the USB/UART TX buffer fills),
//                             which none of today's testing has isolated
//                             as its own variable until now.
bool displayEnabled = true;
bool displayKey = false;          // v95: //displaykey,on|off -- show the key fingerprint on the SECURITY page (saved; v97: off by default)
bool instrumentationEnabled = false; // v73: off at boot (was on) -- //instrumentation,on for bench debugging

bool jbActive = false;
uint32_t jbFilledCount = 0;
bool jbBuffering = true;    // filling to JITTER_TARGET_DEPTH; silence plays, jbExpectedSeq held
unsigned long jbLastPutMs = 0;
bool i2sPlayoutPrimed = false;
unsigned long lastPlayoutMs = 0;

uint32_t jbPacketsReceived = 0;
uint32_t jbPacketsConcealed = 0; // gaps filled with silence
uint32_t jbPacketsDropped = 0;   // duplicates / too-late / out-of-window

uint32_t jbLateStreak = 0;     // consecutive too-late arrivals (resync safety net)
uint32_t jbLateResyncs = 0;
uint32_t jbUnderruns = 0;      // times the buffer ran dry mid-stream or at stream end
uint32_t jbTrimCount = 0;      // frames dropped to trim excess latency
unsigned long jbOverSinceMs = 0;
bool jbUnderrunPending = false; // set at underrun; first packet after it decides whether it was a real glitch

// Rolling loss-rate measurement, computed periodically from the counters
// above (which are lifetime totals) by snapshotting deltas. This is what
// WE are experiencing on OUR incoming audio from the peer — it gets
// reported TO the peer over the heartbeat channel below, so THEY can
// decide whether to adjust what THEY encode with. Loss rate is a
// receive-side measurement by nature; the sender can't see it directly.
const uint32_t LOSS_CHECK_INTERVAL_MS = 2000;
uint32_t lastLossCheckReceived = 0;
uint32_t lastLossCheckConcealed = 0;
unsigned long lastLossCheckMs = 0;
uint8_t measuredLossPct = 0; // 0-100, our measured incoming loss, updated every LOSS_CHECK_INTERVAL_MS
uint8_t peerReportedLossPct = 0; // what the peer says THEY are seeing on OUR outbound audio
unsigned long lastPeerLossReportMs = 0;

// ============================================================================
// TONE GENERATOR — synthesized sine wave, sent out over the network audio
// path in place of mic capture. Two triggers, sharing one generator:
//   1. //tone — manual, for bench-testing the link end to end.
//   2. Automatic "unkey" tone — fires on the falling edge of PTT_INPUT
//      (i.e. right as it releases), a short courtesy-tone-style beep so
//      the remote site knows the local transmission just ended. Disabled
//      by default (duration 0) — opt in with //unkeytone.
// PTT_INPUT always takes priority: if real PTT_INPUT activity starts
// while a tone is playing, the tone is cancelled immediately rather than
// talking over real audio.
// ============================================================================

bool toneActive = false;
unsigned long toneStartMs = 0;
uint32_t toneDurationMs = 0;
float toneFreqHz = 1000.0f;
uint8_t toneLevel = 50;
float tonePhase = 0.0f; // persists across calls so the waveform doesn't click between packets

const float UNKEY_TONE_DEFAULT_FREQ_HZ = 1000.0f;
const uint32_t UNKEY_TONE_DEFAULT_DURATION_MS = 0; // disabled by default — opt in
const uint8_t UNKEY_TONE_DEFAULT_LEVEL = 50;
float unkeyToneFreqHz = UNKEY_TONE_DEFAULT_FREQ_HZ;
uint32_t unkeyToneDurationMs = UNKEY_TONE_DEFAULT_DURATION_MS;
uint8_t unkeyToneLevel = UNKEY_TONE_DEFAULT_LEVEL;

// Full unkey sequence: PRE_DELAY (silence) -> TONE -> POST_DELAY (silence)
// -> stop. All three phases send real audio frames (silence during the
// delays, the tone during TONE) rather than the keepalive marker, which
// is what keeps the remote COR_OUTPUT continuously asserted through the
// whole sequence — see the design note in the conversation this was
// built from. Once POST_DELAY ends, frames stop and the remote side's
// own remoteAudioTimeoutMs + pttdelay (tail-hang) take over from there.
const uint32_t UNKEY_PRE_DELAY_DEFAULT_MS = 200;
const uint32_t UNKEY_POST_DELAY_DEFAULT_MS = 200;
uint32_t unkeyPreDelayMs = UNKEY_PRE_DELAY_DEFAULT_MS;
uint32_t unkeyPostDelayMs = UNKEY_POST_DELAY_DEFAULT_MS;

// TONE phase can be 1-3 individual beeps rather than one continuous tone.
// unkeyToneDurationMs is the length of EACH beep; unkeyBeepGapMs is the
// silence between beeps (only relevant when count > 1). Silence between
// beeps is real audio frames, same reasoning as the pre/post delays —
// keeps the remote COR_OUTPUT continuously asserted through the gaps.
const uint8_t UNKEY_BEEP_COUNT_DEFAULT = 1;
uint8_t unkeyBeepCount = UNKEY_BEEP_COUNT_DEFAULT;
const uint32_t UNKEY_BEEP_GAP_DEFAULT_MS = 100;
uint32_t unkeyBeepGapMs = UNKEY_BEEP_GAP_DEFAULT_MS;
uint8_t unkeyBeepIndex = 0;   // which beep we're currently on (0-based), only meaningful during TONE phase
bool unkeyInGap = false;      // currently in the silence gap between beeps, vs playing a beep

enum UnkeySequencePhase { UNKEY_PHASE_NONE, UNKEY_PHASE_PRE_DELAY, UNKEY_PHASE_TONE, UNKEY_PHASE_POST_DELAY };
UnkeySequencePhase unkeyPhase = UNKEY_PHASE_NONE;
unsigned long unkeyPhaseStartMs = 0;

bool pttInputActiveLast = false; // for edge detection

// ============================================================================
// LINK STATE — each box has two independent, unidirectional signals:
//   PTT_INPUT  (in):  external device pulls this low to say "start
//                      sending my mic audio to the network peer."
//   COR_OUTPUT (out): this device drives this high (inverted/buffered to
//                      an active-low output at J3 pin2) to say "audio is
//                      arriving from the network peer, treat it like a
//                      receiver's squelch just opened."
// These are NOT the RX/TX sides of a single shared radio — they're
// independent per-box request/indicate signals, so there's no RF-level
// half-duplex constraint to worry about here. Full duplex is simply two
// of these running at once: my own PTT_INPUT being active doesn't
// prevent the peer's audio from arriving and asserting my COR_OUTPUT,
// and vice versa.
// ============================================================================

bool pttInputActive = false;

bool corOutputActive = false;
unsigned long corOutputTailHangStart = 0;
const unsigned long COR_OUTPUT_TAIL_HANG_DEFAULT_MS = 500;
unsigned long corOutputTailHangMs = COR_OUTPUT_TAIL_HANG_DEFAULT_MS;

unsigned long lastRemotePacketMs = 0;
const unsigned long REMOTE_AUDIO_TIMEOUT_DEFAULT_MS = 300;
unsigned long remoteAudioTimeoutMs = REMOTE_AUDIO_TIMEOUT_DEFAULT_MS; // COR_OUTPUT release delay after remote audio stops

// ============================================================================
// STATUS LED STATE
// ============================================================================
// Current (v34) mapping -- this has been redefined a few times, so
// spelling it out plainly here:
//   Status LED   (PIN_LED_STATUS) -- physical Ethernet link. Solid ON
//                when the link is up, blinks (~1Hz) when there's no
//                network connection.
//   Link LED     (PIN_LED_LINK)   -- peer board reachability. Solid ON
//                when connected all the way through to the other board
//                (isLinkAlive(), heartbeat current), OFF when not.
//   Connect LED  (PIN_LED_STATE1) -- activity. Blinks fast (~5Hz) while
//                audio (PTT/COR, either direction) or DCN serial data
//                (either direction across the RS-485<->TCP bridge) is
//                actually flowing; OFF when idle.

unsigned long lastStatusBlinkMs = 0;
bool statusLedState = false;
const unsigned long STATUS_LED_BLINK_MS = 100; // ~5Hz toggle (no network) -- fast blink, solid once the link is live

unsigned long lastConnectBlinkMs = 0;
bool connectLedState = false;
const unsigned long CONNECT_LED_BLINK_MS = 100; // ~5Hz toggle -- fast, visibly distinct from Status LED's blink

// ============================================================================
// DCN LINK CONFIG — password, connection state, serial bridge globals.
// Declared here (before any function that uses them) rather than down in
// the DCN section itself: Arduino auto-generates forward declarations for
// FUNCTIONS, but never reorders variable declarations, so anything used
// by setup()/handleConsoleLine()/printNetStatus() has to actually be
// declared before them in the file, not just "somewhere in the sketch."
// (Learned this one from a real build failure — see conversation.)
// ============================================================================

Preferences prefs;

const char* DCN_DEFAULT_PASSWORD = "sierra"; // v67: was 61466146
String dcnPassword = "";

String consoleLineBuf = "";

// v80: this board's DCN address (//setaddr, 1-99, saved). 0 = command
// processor off: the bridge is fully transparent, exactly as in v79.
// Address 00 is left to the controller, by DCN convention.
uint8_t dcnSelfAddr = 0;

// v80: //ping and DCN command-processor state. Declared up here (not with
// their code further down) because globals aren't hoisted and the console
// and //net code, earlier in the file, use them. See //ping -- ICMP ECHO and
// DCN COMMAND PROCESSOR for what they do.
#define DCN_BOARD_TYPE "ROIP1" // DCN board-type field in replies (v80)
#define PING_IDLE       0
#define PING_GAP        1   // waiting to send the next request
#define PING_SEND_WAIT  2   // SEND issued, waiting for SEND_OK (ARP done) or TIMEOUT (ARP failed)
#define PING_REPLY_WAIT 3   // sent, waiting for the echo reply
const uint16_t PING_ID = 0x5352;          // 'SR'
const int PING_DATA_BYTES = 32;
const unsigned long PING_INTERVAL_MS = 1000;
const unsigned long PING_REPLY_TIMEOUT_MS = 1500;  // from the send, so it includes the ARP time
const unsigned long PING_SEND_TIMEOUT_MS = 3000;   // safety net; the W5500's own ARP timeout is ~1.6 s
const uint8_t PING_DEFAULT_COUNT = 4;

uint8_t pingState = PING_IDLE;
uint8_t pingSock = 0xFF;
IPAddress pingTarget;
String pingName = "";         // what was typed (IP or hostname), for the messages
uint8_t pingCount = 0;
uint8_t pingSent = 0;
uint8_t pingRecv = 0;
uint8_t pingArpFails = 0;
uint8_t pingUnreach = 0;
uint16_t pingSeq = 0;
unsigned long pingSendMs = 0;
unsigned long pingNextMs = 0;
uint32_t pingRttMin = 0, pingRttMax = 0, pingRttSum = 0;
bool pingFromDcn = false;     // started by a DCN NETPING command: send the result back over DCN
bool pingQuiet = false;       // v82: //linktest runs pings without printing them
int pingDcnDir = 0;
int pingDcnTo = 0;

#define DCN_DIR_BUS 0   // bytes from the local RS-485 bus (headed to the network)
#define DCN_DIR_NET 1   // bytes from the network peer (headed to the local bus)
#define DCNP_IDLE    0
#define DCNP_HEAD    1  // holding "/FFTT:" while it arrives
#define DCNP_MINE    2  // addressed to us: collecting to end of line
#define DCNP_PASS    3  // someone else's frame: passing through to end of line
#define DCNP_DISCARD 4  // ours but too long: dropping to end of line
const int DCN_FRAME_MAX = 160;
const unsigned long DCN_HEAD_HOLD_MS = 1500;
const unsigned long DCN_FRAME_GAP_MS = 3000;

uint8_t dcnpState[2] = { DCNP_IDLE, DCNP_IDLE };
char dcnpBuf[2][DCN_FRAME_MAX + 1];
int dcnpLen[2] = { 0, 0 };
unsigned long dcnpLastMs[2] = { 0, 0 };
bool dcnpSwallowLf[2] = { false, false };
uint32_t dcnCmdCount = 0;     // frames for this address handled since boot
uint32_t dcnCmdRefused = 0;   // of those, refused as not allowed
bool dcnRollcallPending = false;
unsigned long dcnRollcallAtMs = 0;
int dcnRollcallDir = 0;
int dcnRollcallTo = 0;
unsigned long dcnLastDroppedLogMs = 0;

// Console commands (without //) a DCN frame may run.
const char* const DCN_ALLOWED_CMDS[] = {
  "info", "status", "version", "filters", "bitrate",
  "rxlevel", "txlevel", "levelin", "levelout", "inputlevel", "codec", "opusbitrate", "adaptive",
  "audioin", "audioout", "rxhpf", "plfilter", "txlpf", "emphtc", "idlemute",
  "tone", "unkeytone", "unkeypredelay", "unkeypostdelay", "unkeybeeps", "unkeybeepgap",
  "pttdelay", "audiotimeout", "dacprime", "driftcorrect",
  "localgpio1", "localgpio2", "remotegpio1", "remotegpio2", "gpiorelease",
  "display", "scopegain", "faultlog", "timingreset", "diag"
};

// v99: HUB COMMAND CHANNEL -- see the header. Over the authenticated hub link
// the DCN list applies plus these (reboot is answered first).
#define HUBCMD_MARK0 'C'
#define HUBCMD_MARK1 'M'
#define HUBCMD_MAX_TEXT 240
#define HUBCMD_CHUNK 480
#define HUBCMD_F_LAST    0x01
#define HUBCMD_F_REFUSED 0x02
#define HUBCMD_F_ERROR   0x04
const char* const HUB_EXTRA_CMDS[] = { "reboot", "levels", "security", "get", "opusframe", "opusfec", "jitter",   // v102: get, and the Opus packet/FEC and jitter settings
  "fwupdate", "fwstatus", "fwcancel", "fwconfirm", "fwrollback", "partitions", "export" };                        // v103: network firmware update; //export without the link passwords
uint16_t hubCmdLastId = 0;
bool hubCmdLastValid = false;
String hubCmdLastReply = "";
uint8_t hubCmdLastFlags = 0;
unsigned long hubCmdRebootAtMs = 0;
uint32_t hubCmdCount = 0, hubCmdRefused = 0;

// ============================================================================
// v103: FIRMWARE UPDATE OVER THE NETWORK -- state (functions near loop())
// ============================================================================
// The new firmware is fetched over Ethernet with plain HTTP from the
// roip-cockpit firmware server and written to the OTHER app slot; the
// running firmware and the settings (NVS) are never touched. The image is
// checked three ways before it can boot: its product marker (SRSFWID) must
// say ROIP551, its SHA-256 must match the one the hub sent over the
// authenticated link, and ESP-IDF checks the image itself. The new firmware
// then boots on trial and reverts to the old one by itself unless it gets
// the link to the hub/box back up -- see otaBootCheck() / serviceOtaTrial().
#define FW_PRODUCT "ROIP551"
// The marker the cockpit and the updater look for. v104: printFwStatus() reads
// it (id=), which is what keeps it in the .bin: "used" alone doesn't stop the
// linker's --gc-sections from dropping it, and in v103 it was dropped.
extern const char SRS_FW_ID[];
const char SRS_FW_ID[] __attribute__((used)) = "SRSFWID:" FW_PRODUCT ":" FW_VERSION_NUM ":";

enum { FWU_IDLE = 0, FWU_CONNECT, FWU_HEADERS, FWU_BODY, FWU_READY, FWU_FAILED };
uint8_t fwuState = FWU_IDLE;
String fwuUrl = "", fwuHost = "", fwuPath = "", fwuWantSha = "", fwuError = "", fwuFoundVer = "";
uint16_t fwuPort = 80;
uint32_t fwuWantSize = 0, fwuGot = 0, fwuContentLen = 0;
bool fwuForce = false, fwuFromHub = false, fwuMarkerOk = false;
unsigned long fwuStartMs = 0, fwuLastDataMs = 0, fwuRebootAtMs = 0;
String fwuHdrLine = "";
int fwuHttpStatus = 0;
char fwuTail[48];                 // the end of the previous chunk, for a marker split across two chunks
int fwuTailLen = 0;
void* fwuSha = nullptr;           // mbedtls_sha256_context*, allocated while a download runs
EthernetClient fwuClient;

// trial boot of a new image
bool otaTrial = false;            // this boot is the new firmware's first run(s), not yet confirmed
unsigned long otaTrialLinkSinceMs = 0;
const unsigned long OTA_CONFIRM_LINK_MS = 30000;      // link up this long confirms the new firmware
const unsigned long OTA_CONFIRM_MIN_UPTIME_MS = 60000;
const unsigned long OTA_TRIAL_TIMEOUT_MS = 600000;    // not confirmed in 10 minutes: go back
const uint8_t OTA_MAX_TRIES = 3;                      // boots on trial before going back
String otaLastResult = "";        // "confirmed v103", "rolled back to v102: ...", shown by //fwstatus
bool hubCmdRunning = false;       // a hub command is running handleConsoleLine() (v103: //export leaves secrets out)
unsigned long fwuFailedAtMs = 0, otaConfirmedAtMs = 0, otaBootNoteUntilMs = 0;   // v105: when the FIRMWARE screen shows failed / confirmed / rolled back

const uint32_t DCN_DEFAULT_BAUD = 9600;   // placeholder — set to your actual DCN bus baud rate
uint32_t dcnBaud = DCN_DEFAULT_BAUD;
const uint32_t DCN_TX_SETTLE_US = 100; // margin after last TX byte before dropping 485_DIR

// PAGE_DCN_MONITOR: rolling plain-text tail of the most recent bytes
// seen crossing the RS-485<->network bridge, one buffer per direction.
// This is a live glance, not a log -- the full byte stream is already
// visible in real time over the USB console if that's ever needed.
// Non-printable bytes render as '.' so garbage/binary traffic can't
// corrupt the display; DCN traffic is expected to be readable text.
const int DCN_MONITOR_BUF_SIZE = 32;
char dcnMonitorLocalToNet[DCN_MONITOR_BUF_SIZE] = {0}; // RS-485 in -> sent to peer
char dcnMonitorNetToLocal[DCN_MONITOR_BUF_SIZE] = {0}; // received from peer -> RS-485 out
bool dcnMonitorDirty = false; // set on any new byte, cleared once PAGE_DCN_MONITOR redraws

void dcnMonitorAppend(char* buf, size_t bufSize, const uint8_t* data, int len) {
  if (len <= 0) return;
  int curLen = strlen(buf);
  for (int i = 0; i < len; i++) {
    char c = (char)data[i];
    if (c < 32 || c > 126) c = '.'; // keep it plain-text-safe on screen
    if (curLen >= (int)(bufSize - 1)) {
      memmove(buf, buf + 1, curLen - 1); // drop oldest char, scroll left
      curLen--;
    }
    buf[curLen++] = c;
    buf[curLen] = '\0';
  }
  dcnMonitorDirty = true;
}

// Returns a pointer into buf at the last maxChars characters -- lets the
// draw functions show only as much as fits the display width without
// a separate copy.
const char* dcnMonitorTail(const char* buf, int maxChars) {
  int len = strlen(buf);
  if (len <= maxChars) return buf;
  return buf + (len - maxChars);
}
const uint32_t DCN_RECONNECT_INTERVAL_DEFAULT_MS = 2000; // outbound connect attempt spacing
uint32_t dcnReconnectIntervalMs = DCN_RECONNECT_INTERVAL_DEFAULT_MS;
const uint32_t DCN_AUTH_TIMEOUT_MS = 3000; // max time to wait for peer's password before dropping

unsigned long dcnLastActivityMs = 0; // last time bytes actually crossed the RS-485<->IP bridge
const unsigned long DCN_ACTIVITY_DISPLAY_MS = 400; // how long "Data: ACTIVE" stays lit after a burst

HardwareSerial DcnSerial(1); // ESP32-S3 UART1 — not the same UART as USB/console (UART0)
HardwareSerial Ser2Serial(2); // v87: UART2, serial channel 2 on the next-generation board (IO39/IO40)

unsigned long lastDcnConnectAttemptMs = 0;

bool dcnAuthenticated = false;
bool dcnWaitingForAuth = false;   // true only while we're the acceptor, mid-handshake
unsigned long dcnAuthWaitStartMs = 0;
String dcnAuthRxBuf = "";

// v72: DCN connection-state tracking for the always-on [DCN] console lines
// and the //net DCN section. Lifetime byte counters plus per-connection
// ("session") counters, so a dump shows whether bytes are moving at all and
// in which direction.
bool dcnWasConnected = false;      // a TCP connection existed on the previous pass
// v86: stale-connection recovery -- see dcnCheckStale() and serviceDcnCandidate().
EthernetClient dcnCandidate;           // a new inbound connection arriving while one is open
bool dcnCandidateActive = false;
unsigned long dcnCandidateStartMs = 0;
String dcnCandidateBuf = "";
unsigned long dcnLastListenCheckMs = 0;
const unsigned long DCN_LISTEN_CHECK_MS = 250;
unsigned long dcnPeerDownSinceMs = 0;  // remote has said "not connected" since (0 = it hasn't)
const unsigned long DCN_STALE_MS = 15000;
const unsigned long DCN_STALE_GRACE_MS = 5000; // ignore the remote's view this soon after connecting
uint32_t dcnStaleDrops = 0;
uint32_t dcnReplaced = 0;
bool dcnWeDialed = false;          // this side opened the current/last connection
unsigned long dcnSessionStartMs = 0;
uint32_t dcnBytesToNet = 0;        // RS-485 -> peer, since boot
uint32_t dcnBytesFromNet = 0;      // peer -> RS-485, since boot
uint32_t dcnSessionToNet = 0;
uint32_t dcnSessionFromNet = 0;
uint32_t dcnDialFailures = 0;      // consecutive failed outbound connects
// v73: EthernetClient::connect() blocks loop() until it connects or times
// out -- 1 s by default, every 2 s, when the peer's site has no TCP
// forward. That stalled the console and audio. Now: a shorter timeout,
// a doubling retry interval after each failure (the board keeps
// listening the whole time, so the peer can still dial in), and no
// dialing at all during //setup, or while audio flows once dials have
// been failing. A successful connection, //connect, or a new remote
// address starts over at the normal interval.
const uint16_t DCN_DIAL_TIMEOUT_MS = 500;
const unsigned long DCN_DIAL_BACKOFF_MAX_MS = 10000; // v86: was 60000
bool dcnDialNow = false;           // dial on the next pass regardless of backoff
unsigned long dcnLastDialFailLogMs = 0;
const unsigned long DCN_DIAL_FAIL_LOG_INTERVAL_MS = 30000; // repeat failure line at most this often
unsigned long dcnLastUnbridgedLogMs = 0;
const unsigned long DCN_UNBRIDGED_LOG_INTERVAL_MS = 5000;

// ============================================================================
// SECURE LINKS (v91)
//
// Every link is authenticated. The //setpassword key (site #1) and the
// //setpassword2 key (site #2) are stretched into 32-byte link keys
// (PBKDF2-HMAC-SHA256, 4096 rounds) -- the passphrase itself never crosses
// the network. The serial (DCN) TCP connection starts with a handshake
// (HELLO / ACCEPT / CONFIRM, see roip_seclink.h) in place of the old
// password line: both ends prove they hold the same key and make fresh
// session keys. From then on every audio, heartbeat, GPIO and serial packet
// is AES-256-GCM: tagged only (AUTH) or encrypted too (ENCRYPT). The level
// is the higher of what the two ends ask for (//encrypt,on asks ENCRYPT).
// Unprotected packets are dropped -- except //looptest echoes (0xE0), which
// change nothing. The UDP streams use the keys of the latest serial-link
// session, so a brief serial reconnect doesn't interrupt audio; the
// previous session's keys are kept 5 s for packets in flight.
//
// //legacy,on is the transition setting: the Rev 90 behaviour (password
// line, nothing protected) for a box that must still talk to Rev 90 boxes or
// roip-hub 3.61 and earlier.
// ============================================================================
bool secLegacy = false;          // //legacy,on|off
bool secEncrypt = false;         // //encrypt,on|off
rsl_key_t secKey[2];             // link keys: [0] site #1, [1] site #2
rsl_sess_t secSess;              // the current session (serial channel 1 + UDP)
rsl_sess_t secPrev;              // the previous one, for packets in flight
unsigned long secPrevUntilMs = 0;
const unsigned long SEC_PREV_KEEP_MS = 5000;
uint16_t secEpochNext = 0;       // epochs handed out when this box answers a call
rsl_eng_t dcnHs;                 // handshake on dcnClient
rsl_eng_t candHs;                // handshake on dcnCandidate (a call arriving while connected)
rsl_eng_t probeHs;               // failover check of site #1
rsl_eng_t ser2Hs;                // serial channel 2 to the hub
rsl_sess_t ser2Sess;
rsl_rx_t dcnRx, ser2Rx;
bool ser2Handshaking = false;
int secPeerRole = 0;             // RSL_ROLE_BOX / RSL_ROLE_HUB of the current session's other end
int secPeerFw = 0;
const char* secLastFail = "";    // why the last handshake failed ("" = none yet)
unsigned long secLastFailMs = 0;
bool secLastWasOldPeer = false;  // the other end closed right after our HELLO
uint32_t secHandshakes = 0, secMismatches = 0, secRejects = 0;
uint32_t secDropClear = 0;       // unprotected (or unreadable) packets dropped
uint32_t secDropBad = 0;         // tag check or replay failures
int secLastFailCode = 0;         // v94: RSL_R_* of the last failed handshake (for the display)
uint32_t secCryptoUsSum = 0, secCryptoUsN = 0, secCryptoUsMax = 0;
uint8_t secTxBuf[1500];

// ============================================================================
// SERIAL LINK KEEPALIVE (v97)
// A serial link is one TCP connection, and TCP alone can take minutes to
// notice that the path has gone (cable out, router down, the far box hung):
// with nothing to send, nothing fails. So on a secure link each end sends an
// empty sealed record whenever it has sent nothing for SERKA_INTERVAL_MS
// (SERKA_INTERVAL_MAX_MS with //lowtraffic,max). It costs one small TCP
// segment every 2 s, only while the channel is idle.
//
// Rev 91-96 boxes and roip-hub 3.62-3.74 open an empty record and deliver
// nothing, so sending them is always safe. The other way round, an older end
// never sends one, so the timeout only arms once the other end has sent a
// keepalive (serLive[].peerKa): from then on, no record at all (data or
// keepalive) for about three of its intervals (its spacing is measured) means
// the link is down -- closed, redialed, and shown with a cross on STATUS.
// Legacy links (//legacy,on) carry raw bytes and can't have keepalives.
// Index SL_DCN = serial channel 1, SL_SER2 = channel 2.
// ============================================================================
#define SL_DCN  0
#define SL_SER2 1
struct SerLive {
  unsigned long lastRxMs;      // any record from the other end
  unsigned long lastTxMs;      // any record we sent
  unsigned long lastDataRxMs;  // a record with data
  unsigned long lastKaRxMs;    // a keepalive
  uint32_t peerKaMs;           // the other end's keepalive interval, as measured
  bool peerKa;                 // it sends keepalives: its silence means the link is down
  uint32_t kaSent, kaRecv, timeouts;
  unsigned long lastTimeoutMs;
};
SerLive serLive[2];
const uint32_t SERKA_INTERVAL_MS = 2000;
const uint32_t SERKA_INTERVAL_MAX_MS = 5000;     // //lowtraffic,max (heartbeat every 2 s)
const uint32_t SERKA_TIMEOUT_MIN_MS = 6000;
const uint32_t SERKA_TIMEOUT_MAX_MS = 120000;
void dcnEvent(const char* fmt, ...);    // defined with the DCN code further down
void ser2Event(const char* fmt, ...);
unsigned long probeHsQuietWaitMs = 0;  // failover check passed, waiting for a quiet moment

void rsl_random(uint8_t *buf, size_t len) { esp_fill_random(buf, len); }

bool secOn() { return !secLegacy; }
int secMyMin() { return secEncrypt ? RSL_LVL_ENC : RSL_LVL_AUTH; }

void secNoteUs(uint32_t us) {
  secCryptoUsSum += us;
  secCryptoUsN++;
  if (us > secCryptoUsMax) secCryptoUsMax = us;
  if (secCryptoUsN >= 1000) { secCryptoUsSum /= 2; secCryptoUsN /= 2; } // a slowly moving average
}

// Link keys from the stored passphrases. PBKDF2 takes a moment (~0.1 s each),
// so it runs only at boot and when a key changes.
void secDeriveKeys() {
  rsl_key_derive(&secKey[0], foPass[0].c_str());
  if (foPass[1].length() > 0 && foPass[1] != foPass[0]) rsl_key_derive(&secKey[1], foPass[1].c_str());
  else secKey[1] = secKey[0];
}

// Forget the session (new site, new key, //encrypt or //legacy changed).
void secReset() {
  rsl_sess_clear(&secSess);
  rsl_sess_clear(&secPrev);
  secPrevUntilMs = 0;
  secPeerRole = 0;
  dcnRx.have = 0;
}

const char* secRejectText(int code) {
  switch (code) {
    case RSL_R_KEY_MISMATCH: return "key mismatch -- the other end has no matching key (check //setpassword on both ends, or the node's key on the hub)";
    case RSL_R_ENC_NOT_PERMITTED: return "encryption not permitted there (the hub node has encrypt = off, or its plan has no Encryption) -- //encrypt,off";
    case RSL_R_BAD_PROOF: return "key mismatch -- the proof didn't check";
    case RSL_R_VERSION: return "the other end speaks a different secure-link version";
    case RSL_R_BUSY: return "the other end is busy";
    default: return "refused";
  }
}

void secFail(rsl_eng_t &h, int result, const char* why) {
  h.state = RSL_HS_FAILED;
  h.result = result;
  secLastFail = why;
  secLastFailCode = result;   // v94
  secLastFailMs = millis();
}

void secSendReject(EthernetClient &c, int code) {
  uint8_t m[RSL_LEN_REJECT];
  rsl_make_reject(m, RSL_ROLE_BOX, code);
  c.write(m, sizeof(m));
}

// Start a call: send HELLO with the given site's key.
void secHsBeginInit(rsl_eng_t &h, EthernetClient &c, int site, int flags) {
  memset(&h, 0, sizeof(h));
  h.initiator = 1;
  h.key_idx = site;
  h.start_ms = millis();
  h.state = RSL_HS_WAIT_ACCEPT;
  rsl_make_hello(&h.hs, &secKey[site], RSL_ROLE_BOX, secMyMin(), flags, atoi(FW_VERSION_NUM), macAddress);
  c.write(h.hs.hello, RSL_LEN_HELLO);
}

// Answer a call: wait for its HELLO.
void secHsBeginResp(rsl_eng_t &h) {
  memset(&h, 0, sizeof(h));
  h.initiator = 0;
  h.start_ms = millis();
  h.state = RSL_HS_WAIT_HELLO;
}

// One complete handshake message. 0 = carry on, 1 = done, -1 = failed.
int secHsMessage(rsl_eng_t &h, EthernetClient &c, const uint8_t* m) {
  int type = m[4];
  if (type == RSL_MSG_REJECT) {
    h.rejected_by_peer = 1;
    secRejects++;
    if (m[8] == RSL_R_KEY_MISMATCH) secMismatches++;
    secFail(h, m[8], secRejectText(m[8]));
    return -1;
  }
  if (h.state == RSL_HS_WAIT_ACCEPT && type == RSL_MSG_ACCEPT) {
    int role = 0, level = 0, fw = 0;
    uint16_t ep = 0;
    int rc = rsl_check_accept(&h.hs, &secKey[h.key_idx], m, &role, &level, &fw, &ep);
    if (rc == RSL_R_BAD_PROOF) { secMismatches++; secFail(h, rc, "key mismatch -- the other end has a different key"); return -1; }
    if (rc) { secFail(h, rc, secRejectText(rc)); return -1; }
    if (level < secMyMin()) { secFail(h, RSL_R_VERSION, "the other end agreed to a lower level than this box asked for"); return -1; }
    uint8_t cf[RSL_LEN_CONFIRM];
    rsl_make_confirm(&h.hs, &secKey[h.key_idx], cf);
    c.write(cf, sizeof(cf));
    h.level = level; h.epoch = ep; h.peer_role = role; h.peer_fw = fw;
    h.state = RSL_HS_DONE;
    secHandshakes++;
    return 1;
  }
  if (h.state == RSL_HS_WAIT_HELLO && type == RSL_MSG_HELLO) {
    int rc = rsl_parse_hello(&h.hs, m, &h.hello);
    if (rc) { secSendReject(c, rc); secFail(h, rc, secRejectText(rc)); return -1; }
    int idx = -1;
    if (secKey[foActive].valid && rsl_ct_eq(secKey[foActive].kid, h.hello.kid, RSL_KID_LEN)) idx = foActive;
    else if (foConfigured() && secKey[foActive ^ 1].valid && rsl_ct_eq(secKey[foActive ^ 1].kid, h.hello.kid, RSL_KID_LEN)) idx = foActive ^ 1;
    if (idx < 0) {
      secSendReject(c, RSL_R_KEY_MISMATCH);
      secMismatches++;
      secFail(h, RSL_R_KEY_MISMATCH, "key mismatch -- the box that called has a different key (check //setpassword on both)");
      return -1;
    }
    int lv = rsl_agree_level(h.hello.level, secMyMin(), RSL_LVL_ENC);
    h.key_idx = idx;
    h.level = lv;
    h.epoch = ++secEpochNext;
    h.peer_role = h.hello.role;
    h.peer_fw = h.hello.fw;
    rsl_make_accept(&h.hs, &secKey[idx], RSL_ROLE_BOX, lv, atoi(FW_VERSION_NUM), h.epoch);
    c.write(h.hs.accept, RSL_LEN_ACCEPT);
    h.state = RSL_HS_WAIT_CONFIRM;
    return 0;
  }
  if (h.state == RSL_HS_WAIT_CONFIRM && type == RSL_MSG_CONFIRM) {
    if (rsl_check_confirm(&h.hs, &secKey[h.key_idx], m)) {
      secMismatches++;
      secFail(h, RSL_R_BAD_PROOF, "key mismatch -- the caller's proof didn't check");
      return -1;
    }
    h.state = RSL_HS_DONE;
    secHandshakes++;
    return 1;
  }
  secFail(h, RSL_R_VERSION, "unexpected handshake message");
  return -1;
}

// Runs a handshake on a connection. 0 = in progress, 1 = done, -1 = failed.
// Reads only as many bytes as the current message needs, so whatever follows
// CONFIRM (the first serial records) stays in the socket.
int secHsService(rsl_eng_t &h, EthernetClient &c) {
  if (h.state == RSL_HS_DONE) return 1;
  if (h.state == RSL_HS_FAILED || h.state == RSL_HS_IDLE) return -1;
  if (millis() - h.start_ms > DCN_AUTH_TIMEOUT_MS) {
    secFail(h, RSL_R_BUSY, h.state == RSL_HS_WAIT_HELLO ? "the caller sent no handshake within 3 s"
                                                        : "no answer to the handshake within 3 s");
    return -1;
  }
  while (c.available()) {
    uint8_t b[64];
    int need = (h.have < RSL_MSG_HEAD) ? (RSL_MSG_HEAD - h.have) : (rsl_msg_len(h.in) - h.have);
    int n = 0;
    while (n < need && c.available()) b[n++] = c.read();
    int used = 0;
    int m = rsl_eng_take(&h, b, n, &used);
    if (m < 0) {
      secLastWasOldPeer = true;
      secFail(h, RSL_R_VERSION, h.initiator ? "the other end didn't answer with a secure handshake -- older firmware or hub?"
                                            : "the caller sent no secure handshake -- a Rev 90 box or older hub? (//legacy,on on this box, or upgrade it)");
      return -1;
    }
    if (m == 0) continue;
    h.have = 0;
    int rc = secHsMessage(h, c, h.in);
    if (rc != 0) return rc;
  }
  return 0;
}

// A finished serial-link handshake becomes the session for the serial link and UDP.
void secInstall(rsl_eng_t &h) {
  if (secSess.up) {
    secPrev = secSess;
    secPrevUntilMs = millis() + SEC_PREV_KEEP_MS;
  }
  rsl_sess_start(&secSess, &secKey[h.key_idx], h.hs.ni, h.hs.nr, h.epoch, h.initiator, h.level);
  secPeerRole = h.peer_role;
  secPeerFw = h.peer_fw;
  dcnRx.have = 0;
  secLastWasOldPeer = false;
}

// v97: serial link keepalive (see SERIAL LINK KEEPALIVE above).
void serLiveReset(int i) {
  unsigned long now = millis();
  SerLive &L = serLive[i];
  L.lastRxMs = L.lastTxMs = L.lastDataRxMs = now;
  L.lastKaRxMs = 0;
  L.peerKaMs = SERKA_INTERVAL_MS;
  L.peerKa = false;
}
uint32_t serKaIntervalMs() { return heartbeatSendIntervalMs >= 2000 ? SERKA_INTERVAL_MAX_MS : SERKA_INTERVAL_MS; }
uint32_t serLiveTimeoutMs(int i) {
  uint32_t t = serLive[i].peerKaMs * 3 + 500;
  if (t < SERKA_TIMEOUT_MIN_MS) t = SERKA_TIMEOUT_MIN_MS;
  if (t > SERKA_TIMEOUT_MAX_MS) t = SERKA_TIMEOUT_MAX_MS;
  return t;
}
// A verified record arrived (keepalive = it had no data).
void serLiveRx(int i, bool keepalive) {
  unsigned long now = millis();
  SerLive &L = serLive[i];
  L.lastRxMs = now;
  if (!keepalive) { L.lastDataRxMs = now; return; }
  L.kaRecv++;
  brCount(BR_DCN, false, 0, BR_TCP_HDR + 2 + RSL_OVERHEAD);
  if (L.lastKaRxMs && (long)(L.lastDataRxMs - L.lastKaRxMs) <= 0) {   // two in a row: their spacing is its interval
    uint32_t gap = now - L.lastKaRxMs;
    if (gap >= 500 && gap <= 60000) L.peerKaMs = gap > L.peerKaMs ? gap : (L.peerKaMs * 3 + gap) / 4;
  }
  L.lastKaRxMs = now;
  if (!L.peerKa) {
    L.peerKa = true;
    if (i == SL_DCN) dcnEvent("the other end sends serial keepalives -- a dead link is now noticed within %lus", (unsigned long)(serLiveTimeoutMs(i) / 1000));
    else ser2Event("the hub sends serial keepalives -- a dead link is now noticed within %lus", (unsigned long)(serLiveTimeoutMs(i) / 1000));
  }
}
// One empty sealed record.
void serKaSend(int i) {
  static const uint8_t none = 0;
  EthernetClient &c = (i == SL_SER2) ? ser2Client : dcnClient;
  rsl_sess_t &ss = (i == SL_SER2) ? ser2Sess : secSess;
  uint8_t rec[2 + RSL_OVERHEAD];
  int n = rsl_seal_record(&ss, i == SL_SER2 ? RSL_CH_SER2 : RSL_CH_DCN, &none, 0, rec, sizeof(rec));
  serLive[i].lastTxMs = millis();
  if (n < 0) return;
  if ((int)c.write(rec, n) == n) {
    serLive[i].kaSent++;
    brCount(BR_DCN, true, 0, BR_TCP_HDR + 2 + RSL_OVERHEAD);
  }
}
// "keepalive: heard 0.4 s ago" / "no keepalive from the other end" for //status.
void serLiveText(int i, char* out, size_t n) {
  const SerLive &L = serLive[i];
  if (!secOn()) snprintf(out, n, "legacy link, no keepalive");
  else if (L.peerKa) snprintf(out, n, "keepalive heard %.1f s ago, down after %lu s silent",
                              (millis() - L.lastRxMs) / 1000.0, (unsigned long)(serLiveTimeoutMs(i) / 1000));
  else snprintf(out, n, "no keepalive from the other end: older firmware/hub");
}

// Called every loop pass: send keepalives on idle links, close silent ones.
void serviceSerialKeepalive() {
  if (!secOn()) return;
  unsigned long now = millis();
  uint32_t iv = serKaIntervalMs();
  // channel 1
  if (dcnLinkUp() && secSess.up) {
    SerLive &L = serLive[SL_DCN];
    if (L.peerKa && (long)(now - L.lastRxMs) > (long)serLiveTimeoutMs(SL_DCN)) {
      L.timeouts++;
      L.lastTimeoutMs = now;
      dcnEvent("nothing from %s on serial channel 1 (no data, no keepalive) for %lums -- link down, closing and redialing",
               dcnClient.remoteIP().toString().c_str(), now - L.lastRxMs);
      dcnCloseQuick(dcnClient);
      dcnDialSoon();
    } else if ((long)(now - L.lastTxMs) >= (long)iv) {
      serKaSend(SL_DCN);
    }
  }
  // channel 2 (to the hub)
  if (ser2Up && !ser2Handshaking && ser2Sess.up && ser2Client.connected()) {
    SerLive &L = serLive[SL_SER2];
    if (L.peerKa && (long)(now - L.lastRxMs) > (long)serLiveTimeoutMs(SL_SER2)) {
      L.timeouts++;
      L.lastTimeoutMs = now;
      ser2Close("nothing from the hub (no data, no keepalive) -- link down");
      ser2DialNow = true;
    } else if ((long)(now - L.lastTxMs) >= (long)iv) {
      serKaSend(SL_SER2);
    }
  }
}

// Seal a TCP payload into records and write them. Returns payload bytes written.
size_t secTcpWrite(EthernetClient &c, rsl_sess_t &ss, int ch, const uint8_t* buf, int len) {
  size_t done = 0;
  while (len > 0) {
    int part = len > RSL_TCP_MAX_PAYLOAD ? RSL_TCP_MAX_PAYLOAD : len;
    uint8_t rec[2 + RSL_TCP_MAX_PAYLOAD + RSL_OVERHEAD];
    int n = rsl_seal_record(&ss, ch, buf, part, rec, sizeof(rec));
    if (n < 0) break;
    if ((int)c.write(rec, n) != n) break;
    serLive[ch == RSL_CH_SER2 ? SL_SER2 : SL_DCN].lastTxMs = millis();   // v97
    done += part;
    buf += part;
    len -= part;
  }
  return done;
}

// Read whatever records have arrived; calls deliver() with each payload.
// Returns false if a record failed its check (the caller closes the connection).
bool secTcpRead(EthernetClient &c, rsl_sess_t &ss, rsl_rx_t &rx, int ch, void (*deliver)(const uint8_t*, int)) {
  int guard = 0;
  while (c.available() && guard++ < 8) {
    uint8_t raw[128];
    int n = 0;
    while (n < (int)sizeof(raw) && c.available()) raw[n++] = c.read();
    int off = 0;
    while (off < n) {
      int ready = 0;
      off += rsl_rx_feed(&rx, raw + off, n - off, &ready);
      if (ready < 0) { secDropBad++; return false; }
      if (ready > 0) {
        uint8_t pt[RSL_TCP_MAX_PAYLOAD];
        int m = rsl_open(&ss, ch, rx.buf + 2, ready, pt, sizeof(pt), 1);
        rsl_rx_done(&rx);
        if (m < 0) { secDropBad++; return false; }
        serLiveRx(ch == RSL_CH_SER2 ? SL_SER2 : SL_DCN, m == 0);   // v97: an empty record is a keepalive
        if (m > 0) deliver(pt, m);
      }
    }
  }
  return true;
}

// Open a received UDP packet on channel ch. Returns the plain payload length
// (in out), or -1 = drop it. Legacy mode passes everything through.
int secOpenUdp(int ch, const uint8_t* raw, int len, uint8_t* out, int outmax) {
  if (!secOn()) {
    if (len > outmax) len = outmax;
    memcpy(out, raw, len);
    return len;
  }
  if (len <= 0 || raw[0] != RSL_MAGIC) { secDropClear++; return -1; }
  uint32_t t0 = micros();
  int n = rsl_open(&secSess, ch, raw, len, out, outmax, 0);
  if (n == RSL_E_EPOCH && secPrev.up && (long)(secPrevUntilMs - millis()) > 0)
    n = rsl_open(&secPrev, ch, raw, len, out, outmax, 0);
  secNoteUs(micros() - t0);
  if (n < 0) {
    if (n == RSL_E_TAG || n == RSL_E_REPLAY) secDropBad++; else secDropClear++;
    return -1;
  }
  return n;
}

// Restart the links after a key, //encrypt or //legacy change.
void secRestartLinks(const char* why) {
  secReset();
  if (dcnClient.connected() || dcnClient) dcnCloseQuick(dcnClient);
  resetDcnAuthState();
  if (ser2Up || ser2Client.connected() || ser2Handshaking) ser2Close(why);
  dcnDialSoon();
}

void printSecurityStatus() {
  Con.println(F("--- Security ---"));
  if (!secOn()) {
    Con.println(F("  LEGACY mode (//legacy,on): password line, nothing protected. Turn it off once both ends run Rev 91 / roip-hub 3.62."));
  }
  Con.print(F("  Encrypt:         "));
  Con.println(secEncrypt ? F("on (asks for ENCRYPT)") : F("off (AUTH unless the other end asks for ENCRYPT)"));
  Con.print(F("  Link:            "));
  if (!secOn()) Con.println(F("legacy"));
  else if (dcnClient.connected() && dcnWaitingForAuth) Con.println(F("HANDSHAKE in progress"));
  else if (secSess.up) {
    Con.printf("SECURE -- %s with a %s (fw %d), epoch %u, %s site #%u\n", rsl_level_name(secSess.level),
               secPeerRole == RSL_ROLE_HUB ? "hub" : "box", secPeerFw, (unsigned)secSess.epoch,
               dcnLinkUp() ? "serial link up," : "serial link down (UDP keys kept),", (unsigned)(foActive + 1));
  } else if (secLastFail[0]) {
    Con.printf("not secured -- last attempt %lus ago: %s\n", (millis() - secLastFailMs) / 1000, secLastFail);
  } else Con.println(F("no session yet"));
  for (int i = 0; i < 2; i++) {
    if (i == 1 && !foConfigured()) break;
    char fp[20];
    rsl_fingerprint(&secKey[i], fp);
    Con.printf("  Site #%d key:     %s%s\n", i + 1, secKey[i].valid ? fp : "(none)",
               (i == 0 ? foPass[0].length() : foSitePass(1).length()) < RSL_MIN_PASS_LEN && secKey[i].valid ? "  -- WEAK: under 12 characters, //genkey makes a strong one" : "");
  }
  if (foPass[0] == DCN_DEFAULT_PASSWORD) Con.println(F("  WARNING: site #1 key is still the factory default -- set your own with //setpassword"));
  Con.printf("  Packets:         %lu verified, %lu failed check, %lu unprotected dropped\n",
             (unsigned long)(secSess.n_ok + secPrev.n_ok), (unsigned long)secDropBad, (unsigned long)secDropClear);
  Con.printf("  Handshakes:      %lu ok, %lu key mismatches, %lu refused by the other end\n",
             (unsigned long)secHandshakes, (unsigned long)secMismatches, (unsigned long)secRejects);
  if (secCryptoUsN) Con.printf("  Crypto time:     %lu us average, %lu us max per packet\n",
                               (unsigned long)(secCryptoUsSum / secCryptoUsN), (unsigned long)secCryptoUsMax);
}

void saveSecEncrypt(bool on) {
  prefs.begin("roip", false);
  prefs.putBool("secenc", on);
  prefs.end();
  secEncrypt = on;
}

void saveSecLegacy(bool on) {
  prefs.begin("roip", false);
  prefs.putBool("seclegacy", on);
  prefs.end();
  secLegacy = on;
}

// ============================================================================
// DISPLAY — rotating status pages (LINK / AUDIO / DCN), same 3-page
// rotation approach as the EM1 OLED, and the same dirty-flag redraw
// pattern used on the Station Controller (SSD1309) and DL-1 (16x2 LCD) to
// avoid flicker/tearing from redrawing every loop iteration.
// ============================================================================

#ifdef DISPLAY_SSD1309
U8G2_SSD1309_128X64_NONAME0_F_HW_I2C u8g2(U8G2_R0, /* reset=*/ U8X8_PIN_NONE);
#endif
#ifdef DISPLAY_LCD16X2
LiquidCrystal_I2C lcd(0x27, 16, 2); // standard PCF8574 backpack address — change if yours differs
#endif

// DisplayPage and DisplaySnapshot are declared near the top of the file
// (next to AdaptiveTier) — see the comment there for why.
DisplayPage displayPage = PAGE_BOOT;    // v95: STATUS is the normal page, from boot on, kept up to date;
                                         // PIN_MODE_BTN advances through the rest.
const unsigned long BOOT_SETTLE_MS = 60000;  // v94: after this, items still not up show a cross, not dots
unsigned long lastScopeRedrawMs = 0;
unsigned long lastSecDrawMs = 0;        // v94: SECURITY page redraws at most once a second
// v75: while audio is flowing, DCN MONITOR redraws at most this often
// (new bytes are kept and shown on the next redraw, nothing is lost).
// With no audio it still updates on every batch.
const unsigned long DCN_MONITOR_AUDIO_REDRAW_MS = 250;
unsigned long lastDcnMonitorDrawMs = 0;
const unsigned long SCOPE_REDRAW_INTERVAL_MS = 1000; // PAGE_SCOPE_IN/OUT redraw on their own fixed
                                                     // cadence instead of the change-detection dirty
                                                     // flag below, since a live waveform is
                                                     // basically always "different" every tick.
                                                     // Started at 50ms (20fps) but that caused real,
                                                     // measurable audio breakup on the bench scope --
                                                     // a full SSD1309 framebuffer send is ~1024 bytes
                                                     // over I2C at 400kHz, roughly 20+ms of BLOCKING
                                                     // transfer time, plus the CPU cost of computing
                                                     // 128 line segments -- competing with the audio
                                                     // pipeline's tightly-timed 10ms capture/playout
                                                     // ticks. No other page redraws anywhere near that
                                                     // often (they're change-triggered, not
                                                     // timer-driven), which is why this symptom was
                                                     // specific to these two pages. 300ms (~3fps)
                                                     // reduced but didn't eliminate audible breakup, so
                                                     // slowed further to 1000ms (~1fps) -- a real
                                                     // tradeoff (choppy, near-slideshow trace) traded
                                                     // for less frequent disruption. If breakup is
                                                     // still audible even at this rate, the interval
                                                     // isn't the actual fix anymore -- the real one is
                                                     // a partial/windowed display update instead of a
                                                     // full-buffer send every redraw, since the
                                                     // per-redraw blocking cost is the true problem,
                                                     // not how often it happens.

// Snapshot of what's currently on screen, so serviceDisplay() only redraws
// when something actually changed (or the page rotated) instead of every
// loop iteration.
DisplaySnapshot lastDrawn;

void setupDisplay() {
#ifdef DISPLAY_SSD1309
  u8g2.begin(); // uses the already-configured Wire bus (IO8/IO9, 400kHz)

  // v69: boot splash screen, centered, held for 2 s, then cleared. The
  // first serviceDisplay() call redraws the normal page afterward
  // (lastDrawn.page starts at -1, which forces it).
  {
    const char* splash[4] = {
      "SIERRA RADIO SYSTEMS",
      "RADIO OVER IP BRIDGE",
      "Firmware version " FW_VERSION_NUM,
      "STARTING UP"
    };
    const uint8_t ys[4] = { 12, 28, 44, 60 };
    u8g2.clearBuffer();
    u8g2.setFont(u8g2_font_6x10_tf);
    for (int i = 0; i < 4; i++) {
      int w = u8g2.getStrWidth(splash[i]);
      int x = (128 - w) / 2;
      if (x < 0) x = 0;
      u8g2.drawStr(x, ys[i], splash[i]);
    }
    u8g2.sendBuffer();
    delay(2000);
    u8g2.clearBuffer();
    u8g2.sendBuffer(); // (oledSend()'s first call does a full send anyway)
  }
  Log.println(F("SSD1309 display initialized."));
#endif
#ifdef DISPLAY_LCD16X2
  lcd.init();
  lcd.backlight();
  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print(F("ROIP Rev1"));
  lcd.setCursor(0, 1);
  lcd.print(F("SRS booting..."));
  Log.println(F("16x2 LCD initialized."));
#endif
}

// ============================================================================
// DATA RATE page (v81). Two meters, OUT (left) and IN (right): a half-circle
// arc with a needle on a log scale, 1 kbps at the left end to 1 Mbps at the
// right (ticks at 1, 10, 100 and 1000 kbps, minor ticks at 2 and 5), and
// the rate under each in bold. The bottom line is the total (out + in) on
// the left and the data volume since boot or //bitrate,reset on the right. All figures are IP level: every
// stream (audio, heartbeat, GPIO, DCN) including UDP/TCP and IP headers --
// what crosses the internet. Redrawn once per second, when //bitrate's
// 1-second window completes; see serviceDisplay().
// ============================================================================
float brWinKbpsDir(int d) {
  uint32_t ip = 0;
  for (int c = 0; c < BR_COUNT; c++) ip += brWinIp[d][c];
  return brKbps(ip, brWinMs);
}

// Rate in kbps in at most 5 characters: 0.52, 28.4, 282, 1.23M (Mbps).
void fmtRate(char* buf, size_t n, float kbps) {
  if (brWinMs == 0) snprintf(buf, n, "--");
  else if (kbps < 10.0f) snprintf(buf, n, "%.2f", kbps);
  else if (kbps < 100.0f) snprintf(buf, n, "%.1f", kbps);
  else if (kbps < 1000.0f) snprintf(buf, n, "%.0f", kbps);
  else snprintf(buf, n, "%.2fM", kbps / 1000.0f);
}

// Data volume in at most 6 characters: 512B, 12.3kB, 12.3MB, 1.23GB.
void fmtVolume(char* buf, size_t n, uint64_t bytes) {
  double b = (double)bytes;
  if (b < 1000.0) snprintf(buf, n, "%uB", (unsigned)bytes);
  else if (b < 1.0e6) snprintf(buf, n, "%.1fkB", b / 1.0e3);
  else if (b < 1.0e9) snprintf(buf, n, "%.1fMB", b / 1.0e6);
  else snprintf(buf, n, "%.2fGB", b / 1.0e9);
}


// ============================================================================
// LINK CHECK page (v83): each stream, both directions, at a glance, and the
// most likely fault in plain words on the bottom line. OUT = the remote is
// receiving this board's stream (from its heartbeat report); IN = this board
// is receiving the remote's. ? = not known (the remote isn't being heard, or
// its firmware is older than v72).
// ============================================================================
const char* linkCheckVerdict() {
  if (!ethernetLinkOk()) return "No Ethernet link";
  if (gwUnreachable) return "Gateway not answering";
  if (peerIP == IPAddress(0, 0, 0, 0)) return peerHost.length() ? "Remote name not found" : "No remote address set";
  if (isLinkAlive() && hbFromIP != IPAddress(0, 0, 0, 0) && hbFromIP != peerIP) return "Remote address changed";
  if (!isLinkAlive()) return "Nothing from remote";
  uint8_t we = weHearFlags();
  if (peerHearsKnown()) {
    uint8_t pe = peerHearsFlags;
    if (!(pe & HEARS_HEARTBEAT)) return "Remote can't hear us";
    if (!(pe & HEARS_AUDIO) || !(pe & HEARS_GPIO) || !(we & HEARS_AUDIO) || !(we & HEARS_GPIO)) return "Check port forwards";
  }
  if (!(dcnClient.connected() && dcnAuthenticated && !dcnWaitingForAuth))
    return dcnClient.connected() ? "Serial: password?" : "Serial not connected";
  return "All working";
}

// 0 = no, 1 = yes, 2 = unknown
uint8_t lcOut(uint8_t bit) { return peerHearsKnown() ? ((peerHearsFlags & bit) ? 1 : 0) : 2; }
uint8_t lcIn(uint8_t bit) { return (weHearFlags() & bit) ? 1 : 0; }

#ifdef DISPLAY_SSD1309
void drawMarkSsd1309(int x, int baseY, uint8_t m) {
  if (m == 1) {          // tick
    u8g2.drawLine(x, baseY - 4, x + 2, baseY - 2);
    u8g2.drawLine(x + 2, baseY - 2, x + 7, baseY - 7);
    u8g2.drawLine(x, baseY - 3, x + 2, baseY - 1);
    u8g2.drawLine(x + 2, baseY - 1, x + 7, baseY - 6);
  } else if (m == 0) {   // cross
    u8g2.drawLine(x, baseY - 7, x + 6, baseY - 1);
    u8g2.drawLine(x + 6, baseY - 7, x, baseY - 1);
    u8g2.drawLine(x + 1, baseY - 7, x + 7, baseY - 1);
    u8g2.drawLine(x + 7, baseY - 7, x + 1, baseY - 1);
  } else {
    u8g2.drawStr(x + 1, baseY, "?");
  }
}

void drawLinkCheckPageSsd1309() {
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_helvB08_tf);
  u8g2.drawStr(0, 9, "LINK CHECK");
  u8g2.setFont(u8g2_font_helvR08_tf);
  u8g2.drawStr(80, 9, "OUT");
  u8g2.drawStr(106, 9, "IN");
  const char* names[3] = { "Heartbeat", "Audio", "GPIO" };
  const uint8_t bits[3] = { HEARS_HEARTBEAT, HEARS_AUDIO, HEARS_GPIO };
  for (int i = 0; i < 3; i++) {
    int y = 20 + i * 10;
    u8g2.drawStr(0, y, names[i]);
    drawMarkSsd1309(84, y, lcOut(bits[i]));
    drawMarkSsd1309(107, y, lcIn(bits[i]));
  }
  u8g2.drawStr(0, 50, "Serial");
  uint8_t dcn = (dcnClient.connected() && dcnAuthenticated && !dcnWaitingForAuth) ? 1 : 0;
  drawMarkSsd1309(84, 50, dcn);
  drawMarkSsd1309(107, 50, dcn);
  u8g2.drawHLine(0, 53, 128);
  u8g2.setFont(u8g2_font_helvB08_tf);
  u8g2.drawStr(0, 63, linkCheckVerdict());
  oledSend();
}

// ============================================================================
// LEVELS page (v83): input and output peak level over the last second, on a
// -40 to 0 dBFS bar, with CLIP when samples hit full scale. Aim for peaks
// of about -6 to -3 dBFS on normal speech.
// ============================================================================
void drawLevelBarSsd1309(int y, const char* label, int32_t pk, bool seen, uint32_t clips) {
  const int x0 = 22, w = 76;       // bar from x 22 to 98
  u8g2.setFont(u8g2_font_helvR08_tf);
  u8g2.drawStr(0, y + 8, label);
  u8g2.drawFrame(x0, y, w, 9);
  for (int db = -30; db <= -10; db += 10) {   // scale ticks at -30, -20, -10
    int tx = x0 + (int)((db + 40) * (w - 1) / 40);
    u8g2.drawVLine(tx, y + 9, 2);
  }
  int t3 = x0 + (int)((37) * (w - 1) / 40);   // -3 dBFS target mark
  u8g2.drawVLine(t3, y - 2, 2);
  if (seen) {
    float db = peakToDbfs(pk);
    if (db > -40.0f) {
      int fill = (int)((db + 40.0f) * (float)(w - 2) / 40.0f);
      if (fill > w - 2) fill = w - 2;
      if (fill > 0) u8g2.drawBox(x0 + 1, y + 1, fill, 7);
    }
  }
  char num[16];
  if (clips > 0) snprintf(num, sizeof(num), "CLIP");
  else fmtDbfs(num, sizeof(num), pk, seen);
  u8g2.setFont(clips > 0 ? u8g2_font_helvB08_tf : u8g2_font_helvR08_tf);
  u8g2.drawStr(128 - u8g2.getStrWidth(num), y + 8, num);
}

void drawLevelsPageSsd1309() {
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_helvB08_tf);
  u8g2.drawStr(0, 9, "LEVELS");
  u8g2.setFont(u8g2_font_helvR08_tf);
  u8g2.drawStr(128 - u8g2.getStrWidth("peak dBFS"), 9, "peak dBFS");
  drawLevelBarSsd1309(15, "IN", lvlInPeak, lvlInSeen, lvlInClip);
  drawLevelBarSsd1309(35, "OUT", lvlOutPeak, lvlOutSeen, lvlOutClip);
  char line[40];
  snprintf(line, sizeof(line), "in %u  out %u  aim -6..-3", (unsigned)rxAudioLevel, (unsigned)txAudioLevel);
  u8g2.drawStr(0, 63, line);
  oledSend();
}
#endif

#ifdef DISPLAY_LCD16X2
void drawLinkCheckPageLcd() {
  // "HB+ + Au+ - G+ +" style: first mark OUT, second IN; ? = unknown
  const char mk[3] = { '-', '+', '?' };
  char line[17];
  lcd.clear();
  lcd.setCursor(0, 0);
  snprintf(line, sizeof(line), "HB%c%c Au%c%c GP%c%c", mk[lcOut(HEARS_HEARTBEAT)], mk[lcIn(HEARS_HEARTBEAT)],
           mk[lcOut(HEARS_AUDIO)], mk[lcIn(HEARS_AUDIO)], mk[lcOut(HEARS_GPIO)], mk[lcIn(HEARS_GPIO)]);
  lcd.print(line);
  lcd.setCursor(0, 1);
  snprintf(line, sizeof(line), "%.16s", linkCheckVerdict());
  lcd.print(line);
}

void drawLevelsPageLcd() {
  char a[16], b[16], line[17];
  lcd.clear();
  lcd.setCursor(0, 0);
  fmtDbfs(a, sizeof(a), lvlInPeak, lvlInSeen);
  snprintf(line, sizeof(line), "In  %s dB%s", a, lvlInClip ? " CLIP" : "");
  lcd.print(line);
  lcd.setCursor(0, 1);
  fmtDbfs(b, sizeof(b), lvlOutPeak, lvlOutSeen);
  snprintf(line, sizeof(line), "Out %s dB%s", b, lvlOutClip ? " CLIP" : "");
  lcd.print(line);
}
#endif

// --- SSD1309 page renderers ---
#ifdef DISPLAY_SSD1309
// v75: send only what changed. u8g2.sendBuffer() always transfers the
// whole 1024-byte frame over I2C -- ~25-35 ms at 400 kHz, during which
// loop() does nothing else. The DAC only holds ~30 ms of audio, so any
// redraw triggered by serial traffic (DCN MONITOR on every batch of bytes,
// SUMMARY whenever Data: flips) emptied it: the audio break-up heard
// when serial data came in. Here each 8-pixel row of the new frame is
// compared with what was last sent, and only the span of changed 8x8
// tiles in that row goes out with updateDisplayArea(). A typical status
// change is a few tiles (~1-3 ms); a whole new text line is two rows
// (~6 ms). A page change still sends most of the screen, but that only
// happens on a button press.
static uint8_t oledShadow[1024];   // what the panel currently shows
static bool oledShadowValid = false;

void oledSend() {
  uint8_t* buf = u8g2.getBufferPtr();
  const int tw = u8g2.getBufferTileWidth();   // 16 for 128 px
  const int th = u8g2.getBufferTileHeight();  // 8 for 64 px
  const int rowBytes = tw * 8;
  if (tw * th * 8 > (int)sizeof(oledShadow)) { // different panel size -- just send it all
    u8g2.sendBuffer();
    return;
  }
  if (!oledShadowValid) {
    u8g2.sendBuffer();
    memcpy(oledShadow, buf, tw * th * 8);
    oledShadowValid = true;
    return;
  }
  for (int ty = 0; ty < th; ty++) {
    uint8_t* row = buf + ty * rowBytes;
    uint8_t* shadowRow = oledShadow + ty * rowBytes;
    int first = -1, last = -1;
    for (int tx = 0; tx < tw; tx++) {
      if (memcmp(row + tx * 8, shadowRow + tx * 8, 8) != 0) {
        if (first < 0) first = tx;
        last = tx;
      }
    }
    if (first >= 0) {
      u8g2.updateDisplayArea(first, ty, last - first + 1, 1);
      memcpy(shadowRow + first * 8, row + first * 8, (last - first + 1) * 8);
    }
  }
}

void drawLinkPageSsd1309(const DisplaySnapshot &s) {
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_6x10_tf);
  u8g2.drawStr(0, 12, "LINK");
  u8g2.drawStr(0, 28, s.linkUp ? (s.gwBad ? "Eth: UP, NO GATEWAY" : "Ethernet: UP") : "Ethernet: DOWN");
  char ipLine[24];
  snprintf(ipLine, sizeof(ipLine), "IP: %s", s.ip.toString().c_str());
  u8g2.drawStr(0, 42, ipLine);
  u8g2.drawStr(0, 56, s.peerAlive ? "Peer: ALIVE" : "Peer: no heartbeat");
  oledSend();
}

void drawAudioPageSsd1309(const DisplaySnapshot &s) {
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_6x10_tf);
  u8g2.drawStr(0, 12, "AUDIO");
  u8g2.drawStr(0, 28, s.ptt ? "PTT: ACTIVE" : "PTT: idle");
  u8g2.drawStr(0, 42, s.audioTx ? "TX Audio: sending" : "TX Audio: idle");
  u8g2.drawStr(0, 56, s.cor ? "RX (COR): ACTIVE" : "RX (COR): idle");
  oledSend();
}

void drawSerialPageSsd1309(const DisplaySnapshot &s) {
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_6x10_tf);
  // v87: both serial channels
  u8g2.drawStr(0, 12, "SERIAL");
  char line[24];
  snprintf(line, sizeof(line), "1 DCN %s %s", !s.dcnConnected ? "no link" : s.dcnAuthed ? "OK  " : "auth?",
           s.dcnDataActive ? "DATA" : "");
  u8g2.drawStr(0, 28, line);
  snprintf(line, sizeof(line), "2     %s %s", s.ser2State == 0 ? "off" : s.ser2State == 1 ? "no link" : "OK  ",
           s.ser2DataActive ? "DATA" : "");
  u8g2.drawStr(0, 42, line);
  if (uartCount >= 2) u8g2.drawStr(0, 56, "UARTs: 1=IO17/18 2=IO39/40");
  else snprintf(line, sizeof(line), "UART IO17/18: ch %u", (unsigned)uartRoute), u8g2.drawStr(0, 56, line);
  oledSend();
}

// Live plain-text tail of DCN traffic in both directions. Only shows the
// most recent ~17 chars per direction (128px / 6px-per-char at this
// font, minus the 4-char label) -- a glance at what's currently moving,
// not a scrollback log. Redrawn on new bytes via dcnMonitorDirty rather
// than a fixed timer, same as every other non-scope page; DCN traffic
// is low-rate enough (default 9600 baud, bursty) that this won't compete
// with the audio pipeline the way the scope pages' fixed-timer redraws
// did.
void drawDcnMonitorSsd1309() {
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_6x10_tf);
  u8g2.drawStr(0, 12, "DCN MONITOR");
  char line[24];
  snprintf(line, sizeof(line), "S>N:%s", dcnMonitorTail(dcnMonitorLocalToNet, 16));
  u8g2.drawStr(0, 32, line);
  snprintf(line, sizeof(line), "N>S:%s", dcnMonitorTail(dcnMonitorNetToLocal, 16));
  u8g2.drawStr(0, 50, line);
  oledSend();
}

void drawGpioPageSsd1309(const DisplaySnapshot &s) {
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_6x10_tf);
  u8g2.drawStr(0, 12, "GPIO");
  char line[24];
  snprintf(line, sizeof(line), "IN1: %s  IN2: %s", s.gpioIn1 ? "ACTIVE" : "idle", s.gpioIn2 ? "ACTIVE" : "idle");
  u8g2.drawStr(0, 30, line);
  snprintf(line, sizeof(line), "OUT1: %s  OUT2: %s", s.gpioOut1 ? "ON" : "off", s.gpioOut2 ? "ON" : "off");
  u8g2.drawStr(0, 48, line);
  oledSend();
}

// Needle position along the arc, 0 = left end (1 kbps or less), 1 = right (1 Mbps or more).
float rateGaugeFrac(float kbps) {
  if (kbps <= 1.0f) return 0.0f;
  float f = log10f(kbps) / 3.0f;
  return f > 1.0f ? 1.0f : f;
}

void gaugePoint(int cx, int cy, float radius, float frac, int &x, int &y) {
  float a = PI * (1.0f - frac); // 180 degrees (left) to 0 (right)
  x = cx + (int)lroundf(radius * cosf(a));
  y = cy - (int)lroundf(radius * sinf(a));
}

void drawRateGaugeSsd1309(int cx, int cy, int r, float kbps, const char* label) {
  u8g2.drawCircle(cx, cy, r, U8G2_DRAW_UPPER_LEFT | U8G2_DRAW_UPPER_RIGHT);
  int x0, y0, x1, y1;
  for (int d = 0; d <= 3; d++) {          // major ticks: 1, 10, 100, 1000 kbps
    gaugePoint(cx, cy, r - 4, d / 3.0f, x0, y0);
    gaugePoint(cx, cy, r, d / 3.0f, x1, y1);
    u8g2.drawLine(x0, y0, x1, y1);
  }
  for (int d = 0; d < 3; d++) {           // minor ticks: 2 and 5 in each decade
    for (int m = 0; m < 2; m++) {
      float f = (d + log10f(m == 0 ? 2.0f : 5.0f)) / 3.0f;
      gaugePoint(cx, cy, r - 2, f, x0, y0);
      gaugePoint(cx, cy, r, f, x1, y1);
      u8g2.drawLine(x0, y0, x1, y1);
    }
  }
  if (brWinMs > 0) {                      // no needle until the first figure exists
    gaugePoint(cx, cy, r - 6, rateGaugeFrac(kbps), x1, y1);
    u8g2.drawLine(cx, cy, x1, y1);
  }
  u8g2.drawDisc(cx, cy, 2);

  // Fonts: Helvetica 8 regular for labels, bold for the readings. (A 4-px
  // font can't draw "1M" legibly -- it reads as "1H" -- so the scale ends
  // aren't labelled; the reading under the needle says the value.)
  u8g2.setFont(u8g2_font_helvR08_tf);
  int w = u8g2.getStrWidth(label);
  u8g2.drawStr(cx - w / 2, 9, label);     // OUT / IN above the arc
  char num[10];
  fmtRate(num, sizeof(num), kbps);
  u8g2.setFont(u8g2_font_helvB08_tf);
  w = u8g2.getStrWidth(num);
  u8g2.drawStr(cx - w / 2, cy + 12, num); // the rate under the hub
}

void drawDataRatePageSsd1309() {
  u8g2.clearBuffer();
  float outK = brWinKbpsDir(0);
  float inK = brWinKbpsDir(1);
  drawRateGaugeSsd1309(32, 40, 24, outK, "OUT");
  drawRateGaugeSsd1309(96, 40, 24, inK, "IN");
  u8g2.setFont(u8g2_font_helvR08_tf);
  int w = u8g2.getStrWidth("kbps");
  u8g2.drawStr(64 - w / 2, 9, "kbps");
  char tot[10], vol[10], line[24];
  fmtRate(tot, sizeof(tot), outK + inK);
  snprintf(line, sizeof(line), "Total %s", tot);
  u8g2.drawStr(0, 63, line);              // total rate, left
  fmtVolume(vol, sizeof(vol), brVolBytes);
  snprintf(line, sizeof(line), "Vol %s", vol);
  u8g2.drawStr(128 - u8g2.getStrWidth(line), 63, line); // data volume, right
  oledSend();
}

// Short label for the display's "incoming codec" flag -- matches the
// //codec command's own names (pcm/adpcm/ulaw/opus) but uppercase
// and terse enough to fit the concise page's character budget.
const char* codecLabel(uint8_t type) {
  switch (type) {
    case AUDIO_PKT_PCM:   return "PCM";
    case AUDIO_PKT_ADPCM: return "ADPCM";
    case AUDIO_PKT_ULAW:  return "ULAW";
    case AUDIO_PKT_OPUS:  return "OPUS";
    default:              return "--"; // 0xFF sentinel — nothing received yet
  }
}

// PAGE_SUMMARY: one line each for link/audio/DCN/GPIO. First page shown
// on boot; PIN_MODE_BTN advances to the next page in the rotation (see
// serviceModeButton()). Codes kept short to fit 128px width at this font
// (~21 chars/line): inputs A=active/-=idle, outputs 1=on/0=off.
void drawConcisePageSsd1309(const DisplaySnapshot &s) {
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_6x10_tf);
  char line[24];

  snprintf(line, sizeof(line), "Eth:%s Pr:%s", s.linkUp ? (s.gwBad ? "NO GW" : "UP") : "DOWN", s.peerAlive ? "OK" : "LOST");
  u8g2.drawStr(0, 14, line);

  // Incoming codec flag at the end -- reflects what the PEER is actually
  // sending right now (per-packet tag), not this board's own //codec
  // setting, which only controls this board's outgoing encoding. The two
  // can legitimately differ; see the codec-mismatch discussion elsewhere.
  snprintf(line, sizeof(line), "TX:%s RX:%s %s", s.audioTx ? "ACT" : "---", s.cor ? "ACT" : "---", codecLabel(s.incomingCodec));
  u8g2.drawStr(0, 30, line);

  snprintf(line, sizeof(line), "DCN:%s Data:%s", (s.dcnConnected && s.dcnAuthed) ? "OK" : "--", s.dcnDataActive ? "ACT" : "---");
  u8g2.drawStr(0, 46, line);

  snprintf(line, sizeof(line), "I1:%s I2:%s O1:%s O2:%s",
           s.gpioIn1 ? "A" : "-", s.gpioIn2 ? "A" : "-",
           s.gpioOut1 ? "1" : "0", s.gpioOut2 ? "1" : "0");
  u8g2.drawStr(0, 62, line);

  oledSend();
}

// Generic oscilloscope-style trace, same idea as the standalone waveform
// bring-up test. Nearest-neighbor downsamples `numSamples` (160, one
// 10ms frame) across the 128px display width and scales full-scale
// int16 amplitude to the trace band's height.
void drawWaveformSsd1309(const int16_t* samples, int numSamples, const char* title, uint8_t gain) {
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_6x10_tf);
  char titleLine[24];
  if (gain == 0) snprintf(titleLine, sizeof(titleLine), "%s  auto", title);
  else snprintf(titleLine, sizeof(titleLine), "%s  x%u", title, (unsigned)gain);
  u8g2.drawStr(0, 10, titleLine);

  const int traceTop = 14;
  const int traceHeight = 48; // spans y 14..62, leaving room for the title above
  const int traceMid = traceTop + traceHeight / 2;

  // Full-scale reference: 32768 / gain for fixed gain, or this frame's own
  // peak for auto (floored so near-silence stays a flat line instead of
  // amplifying noise to full height).
  int32_t fullScale;
  if (gain == 0) {
    int32_t peak = 0;
    for (int i = 0; i < numSamples; i++) {
      int32_t v = samples[i];
      if (v < 0) v = -v;
      if (v > peak) peak = v;
    }
    fullScale = (peak < 512) ? 512 : peak;
  } else {
    fullScale = 32768 / gain;
  }

  int prevX = 0, prevY = traceMid;
  for (int x = 0; x < 128; x++) {
    int idx = (x * numSamples) / 128;
    if (idx >= numSamples) idx = numSamples - 1;
    int16_t sample = samples[idx];
    int y = traceMid - (int)(((int32_t)sample * (traceHeight / 2)) / fullScale);
    if (y < traceTop) y = traceTop;
    if (y > traceTop + traceHeight) y = traceTop + traceHeight;
    if (x > 0) u8g2.drawLine(prevX, prevY, x, y);
    prevX = x;
    prevY = y;
  }

  oledSend();
}
#endif

// --- 16x2 LCD page renderers — one short line of status per row ---
#ifdef DISPLAY_LCD16X2
void drawLinkPageLcd(const DisplaySnapshot &s) {
  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print(s.linkUp ? (s.gwBad ? F("LINK: NO GATEWAY") : F("LINK: UP")) : F("LINK: DOWN"));
  lcd.setCursor(0, 1);
  char line[17];
  snprintf(line, sizeof(line), "%s %s", s.ip.toString().c_str(), s.peerAlive ? "ALV" : "---");
  lcd.print(line);
}

void drawAudioPageLcd(const DisplaySnapshot &s) {
  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print(s.ptt ? F("PTT: ACTIVE") : F("PTT: idle"));
  lcd.setCursor(0, 1);
  char line[17];
  snprintf(line, sizeof(line), "TX:%s RX:%s", s.audioTx ? "ACT" : "---", s.cor ? "ACT" : "---");
  lcd.print(line);
}

void drawSerialPageLcd(const DisplaySnapshot &s) {
  lcd.clear();
  lcd.setCursor(0, 0);
  char line[17];
  snprintf(line, sizeof(line), "1:%s %s", !s.dcnConnected ? "no link" : s.dcnAuthed ? "OK" : "auth?", s.dcnDataActive ? "ACT" : "");
  lcd.print(line);
  lcd.setCursor(0, 1);
  snprintf(line, sizeof(line), "2:%s %s", s.ser2State == 0 ? "off" : s.ser2State == 1 ? "no link" : "OK", s.ser2DataActive ? "ACT" : "");
  lcd.print(line);
}

// 16 chars/line fits "S>N:" (4) + 12 chars of tail per direction, one
// direction per row -- a natural fit, unlike the scope pages.
void drawDcnMonitorLcd() {
  lcd.clear();
  char line[17];
  lcd.setCursor(0, 0);
  snprintf(line, sizeof(line), "S>N:%s", dcnMonitorTail(dcnMonitorLocalToNet, 12));
  lcd.print(line);
  lcd.setCursor(0, 1);
  snprintf(line, sizeof(line), "N>S:%s", dcnMonitorTail(dcnMonitorNetToLocal, 12));
  lcd.print(line);
}

void drawGpioPageLcd(const DisplaySnapshot &s) {
  lcd.clear();
  lcd.setCursor(0, 0);
  char line[17];
  snprintf(line, sizeof(line), "IN1:%s IN2:%s", s.gpioIn1 ? "ACT" : "---", s.gpioIn2 ? "ACT" : "---");
  lcd.print(line);
  lcd.setCursor(0, 1);
  snprintf(line, sizeof(line), "OUT1:%s OUT2:%s", s.gpioOut1 ? "ON" : "off", s.gpioOut2 ? "ON" : "off");
  lcd.print(line);
}

// v81 DATA RATE page, 2 lines: "Out282  In0.52" / "Tot282  12.3MB" (kbps, IP level).
void drawDataRatePageLcd() {
  char a[10], b[10], line[17];
  lcd.clear();
  fmtRate(a, sizeof(a), brWinKbpsDir(0));
  fmtRate(b, sizeof(b), brWinKbpsDir(1));
  lcd.setCursor(0, 0);
  snprintf(line, sizeof(line), "Out%-6sIn%s", a, b);
  lcd.print(line);
  fmtRate(a, sizeof(a), brWinKbpsDir(0) + brWinKbpsDir(1));
  fmtVolume(b, sizeof(b), brVolBytes);
  lcd.setCursor(0, 1);
  snprintf(line, sizeof(line), "Tot%-6s%s", a, b);
  lcd.print(line);
}

// Concise mode: only 2 rows available, so link+audio share row 0 and
// DCN+GPIO share row 1, each collapsed to a single active/idle summary
// rather than the SSD1309 concise page's per-signal detail.
void drawConcisePageLcd(const DisplaySnapshot &s) {
  lcd.clear();
  char line[17];
  lcd.setCursor(0, 0);
  snprintf(line, sizeof(line), "Lnk:%s Aud:%s",
           s.linkUp ? (s.gwBad ? "GW?" : "UP") : "DN",
           (s.audioTx || s.cor) ? "ACT" : "off");
  lcd.print(line);
  lcd.setCursor(0, 1);
  snprintf(line, sizeof(line), "Dcn:%s Gpio:%s",
           (s.dcnConnected && s.dcnAuthed) ? "OK" : "--",
           (s.gpioIn1 || s.gpioIn2 || s.gpioOut1 || s.gpioOut2) ? "ACT" : "off");
  lcd.print(line);
}
#endif

// ============================================================================
// STATUS and SECURITY pages (v94)
//
// STATUS (v95; v94 called it STARTUP CHECK) is the normal page, from power-up on:
// Ethernet, the link to the hub (or the other box), authentication, encryption,
// and each channel (audio, serial 1, serial 2, GPIO), each with a tick when it's
// working, kept up to date. The bottom line names the first thing not working,
// or says ALL SYSTEMS UP. The mode button moves through the other pages.
//
// SECURITY shows whether authentication and encryption are on and working: the
// link level, the key fingerprint (same as //security and the cockpit's handoff),
// packets verified and failed, and the reason if the secure link isn't up.
//
// "Working" means verified packets are arriving: a session alone isn't enough.
// ============================================================================
uint32_t secOkSeen = 0, secBadSeen = 0;
unsigned long secOkMs = 0, secBadMs = 0;
const unsigned long SEC_FRESH_MS = 5000;     // a verified packet this recently = working (heartbeats are 1/s)

// Notice verified packets and tag failures as they happen (called every loop by serviceDisplay()).
void secHealthTrack() {
  uint32_t ok = secSess.n_ok + secPrev.n_ok + ser2Sess.n_ok;
  if (ok != secOkSeen) { secOkSeen = ok; secOkMs = millis(); }
  if (secDropBad != secBadSeen) { secBadSeen = secDropBad; secBadMs = millis(); }
}
bool secRecentOk() { return secOkMs != 0 && (millis() - secOkMs) < SEC_FRESH_MS; }
bool secRecentBad() { return secBadMs != 0 && (millis() - secBadMs) < SEC_FRESH_MS * 2; }
bool secRecentFail(int code) {
  return !secSess.up && secLastFailCode == code && secLastFailMs != 0 && (millis() - secLastFailMs) < 60000UL;
}

uint8_t secAuthState() {
  if (!secOn()) return HS_OFF;
  if (!secSess.up) return (secRecentFail(RSL_R_KEY_MISMATCH) || secRecentFail(RSL_R_BAD_PROOF)) ? HS_FAIL : HS_WAIT;
  if (secRecentOk()) return HS_OK;
  return secRecentBad() ? HS_FAIL : HS_WAIT;
}
uint8_t secEncState() {
  if (!secOn()) return HS_OFF;
  if (secSess.up) {
    if (secSess.level != RSL_LVL_ENC) return HS_OFF;         // the link is at AUTH: encryption not in use
    return secAuthState() == HS_OK ? HS_OK : secAuthState();
  }
  if (secRecentFail(RSL_R_ENC_NOT_PERMITTED)) return HS_FAIL;
  return HS_WAIT;
}
const char* secAuthWord(uint8_t st) {
  return st == HS_OK ? "working" : st == HS_FAIL ? "FAILING" : st == HS_OFF ? "off (legacy)" : "waiting";
}
const char* secEncWord(uint8_t st) {
  if (st == HS_OK) return "working";
  if (st == HS_FAIL) return "REFUSED";
  if (st == HS_OFF) return secOn() ? (secEncrypt ? "not in use" : "not used") : "off (legacy)";
  return "waiting";
}
// One line saying how the secure link is, or why it isn't up.
const char* secVerdict() {
  if (!secOn()) return "LEGACY: not protected";
  if (secSess.up) {
    uint8_t a = secAuthState();
    if (a == HS_FAIL) return "Packets failing check";
    if (a != HS_OK) return "Secure, no packets yet";
    return secSess.level == RSL_LVL_ENC ? "Encrypted + authentic" : "Authenticated (AUTH)";
  }
  if (secRecentFail(RSL_R_KEY_MISMATCH) || secRecentFail(RSL_R_BAD_PROOF)) return "Key mismatch: check";
  if (secRecentFail(RSL_R_ENC_NOT_PERMITTED)) return "Encryption refused";
  if (secRecentFail(RSL_R_VERSION)) return "Old hub or firmware?";
  if (!dcnClient.connected()) return "Serial link not up";
  return "Secure handshake...";
}

bool linkHealthBooting() { return millis() < BOOT_SETTLE_MS; }

void linkHealth(LinkHealth &h) {
  bool booting = linkHealthBooting();
  uint8_t notYet = booting ? HS_WAIT : HS_FAIL;
  bool ip = Ethernet.localIP() != IPAddress(0, 0, 0, 0);
  h.eth = (ethernetLinkOk() && ip) ? HS_OK : notYet;
  h.link = isLinkAlive() ? HS_OK : notYet;
  h.auth = secAuthState();
  if (h.auth == HS_WAIT && !booting) h.auth = HS_FAIL;
  h.enc = secEncState();
  if (h.enc == HS_WAIT && !booting) h.enc = secEncrypt ? HS_FAIL : HS_WAIT;   // not asked for: unknown until a session
  h.audio = (lcIn(HEARS_AUDIO) == 1 && lcOut(HEARS_AUDIO) != 0) ? HS_OK : notYet;
  // v97: no Ethernet link = the serial links are down, whatever the sockets still think
  bool ethUp = ethernetLinkOk();
  h.ser1 = (ethUp && dcnClient.connected() && dcnAuthenticated && !dcnWaitingForAuth) ? HS_OK : notYet;
  h.ser2 = !ser2Enabled ? HS_OFF : ((ethUp && ser2Up) ? HS_OK : notYet);
  h.gpio = (lcIn(HEARS_GPIO) == 1 && lcOut(HEARS_GPIO) != 0) ? HS_OK : notYet;
  // everything that is turned on must be OK; encryption counts only when it's in use or asked for
  bool encFine = h.enc == HS_OK || (h.enc == HS_OFF && !secEncrypt);
  h.allUp = h.eth == HS_OK && h.link == HS_OK && (h.auth == HS_OK || h.auth == HS_OFF) && encFine &&
            h.audio == HS_OK && h.ser1 == HS_OK && (h.ser2 == HS_OK || h.ser2 == HS_OFF) && h.gpio == HS_OK;
  if (h.allUp) h.note = secOn() ? "ALL SYSTEMS UP" : "ALL UP (NO SECURITY)";
  else if (!ethernetLinkOk()) h.note = "Waiting for Ethernet";
  else if (!ip) h.note = "Getting an IP address";
  else if (h.link != HS_OK) h.note = peerIP == IPAddress(0, 0, 0, 0) ? (peerHost.length() ? "Looking up remote" : "No remote address set")
                                                                    : gwUnreachable ? "Gateway not answering" : "Connecting to remote";
  else if (h.auth != HS_OK && h.auth != HS_OFF) h.note = secVerdict();
  else if (!encFine) h.note = secEncState() == HS_FAIL ? "Encryption refused" : "Waiting: encryption";
  else if (h.ser1 != HS_OK) h.note = dcnClient.connected() ? "Serial 1: logging in" : "Serial 1 not connected";
  else if (h.audio != HS_OK) h.note = "Waiting: audio";
  else if (h.gpio != HS_OK) h.note = "Waiting: GPIO";
  else if (h.ser2 != HS_OK && h.ser2 != HS_OFF) h.note = ser2Uart() ? "Serial 2 not connected" : "Serial 2: no UART";
  else h.note = "Starting...";
}
uint32_t linkHealthSig(const LinkHealth &h) {
  uint32_t sig = 0;
  const uint8_t v[8] = { h.eth, h.link, h.auth, h.enc, h.audio, h.ser1, h.ser2, h.gpio };
  for (int i = 0; i < 8; i++) sig = (sig << 3) | (v[i] & 7);
  return (sig ^ (uint32_t)(uintptr_t)h.note) ^ (h.allUp ? 0x80000000UL : 0);
}
uint32_t secPageSig() {
  uint32_t ok = secSess.n_ok + secPrev.n_ok + ser2Sess.n_ok;
  return ((uint32_t)secAuthState() << 28) ^ ((uint32_t)secEncState() << 24) ^ ((uint32_t)secSess.level << 20) ^
         ((uint32_t)foActive << 19) ^ ((uint32_t)displayKey << 18) ^ (ok * 2654435761UL) ^ (secDropBad * 40503UL) ^ (uint32_t)(uintptr_t)secVerdict();
}

#ifdef DISPLAY_SSD1309
// tick / cross / ... (waiting) / - (off), sized like the LINK CHECK page's marks
void drawHealthMarkSsd1309(int x, int baseY, uint8_t st) {
  if (st == HS_OK) drawMarkSsd1309(x, baseY, 1);
  else if (st == HS_FAIL) drawMarkSsd1309(x, baseY, 0);
  else if (st == HS_OFF) u8g2.drawHLine(x + 1, baseY - 4, 6);
  else { u8g2.drawPixel(x, baseY - 1); u8g2.drawPixel(x + 3, baseY - 1); u8g2.drawPixel(x + 6, baseY - 1); }
}

void drawBootPageSsd1309(const LinkHealth &h) {
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_helvB08_tf);
  u8g2.drawStr(0, 9, "STATUS");
  u8g2.setFont(u8g2_font_helvR08_tf);
  const char* v = "v" FW_VERSION_NUM;
  u8g2.drawStr(128 - u8g2.getStrWidth(v), 9, v);
  const char* l1[4] = { "Ethernet", "Link", "Auth", "Encrypt" };
  const uint8_t s1[4] = { h.eth, h.link, h.auth, h.enc };
  const char* l2[4] = { "Audio", "Serial 1", "Serial 2", "GPIO" };
  const uint8_t s2[4] = { h.audio, h.ser1, h.ser2, h.gpio };
  for (int i = 0; i < 4; i++) {
    int y = 20 + i * 10;
    u8g2.drawStr(0, y, l1[i]);
    drawHealthMarkSsd1309(50, y, s1[i]);
    u8g2.drawStr(67, y, l2[i]);
    drawHealthMarkSsd1309(118, y, s2[i]);
  }
  u8g2.drawHLine(0, 53, 128);
  u8g2.setFont(u8g2_font_helvB08_tf);
  int w = u8g2.getStrWidth(h.note);
  u8g2.drawStr(h.allUp ? (128 - w) / 2 : 0, 63, h.note);
  oledSend();
}

void drawSecurityPageSsd1309() {
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_helvB08_tf);
  u8g2.drawStr(0, 9, "SECURITY");
  const char* lvl = !secOn() ? "LEGACY" : !secSess.up ? "--" : rsl_level_name(secSess.level);
  u8g2.drawStr(128 - u8g2.getStrWidth(lvl), 9, lvl);
  // v95: body in the small 5x7 font (25 characters a line) so the whole key fingerprint fits
  u8g2.setFont(u8g2_font_5x7_tf);
  uint8_t a = secAuthState(), e = secEncState();
  const char* aw = secAuthWord(a);
  const char* ew = secEncWord(e);
  u8g2.drawStr(0, 19, "Authentication");
  u8g2.drawStr(128 - u8g2.getStrWidth(aw), 19, aw);
  u8g2.drawStr(0, 28, "Encryption");
  u8g2.drawStr(128 - u8g2.getStrWidth(ew), 28, ew);
  char line[40];
  if (!displayKey) snprintf(line, sizeof(line), "Key hidden (//displaykey)");   // v95
  else if (secKey[foActive].valid) {
    char fp[20];
    rsl_fingerprint(&secKey[foActive], fp);
    snprintf(line, sizeof(line), "Key %s", fp);
  } else snprintf(line, sizeof(line), "Key: none set");
  u8g2.drawStr(0, 37, line);
  snprintf(line, sizeof(line), "Pkts %lu ok %lu bad", (unsigned long)(secSess.n_ok + secPrev.n_ok + ser2Sess.n_ok), (unsigned long)secDropBad);
  u8g2.drawStr(0, 46, line);
  u8g2.drawHLine(0, 53, 128);
  u8g2.setFont(u8g2_font_helvB08_tf);
  u8g2.drawStr(0, 63, secVerdict());
  oledSend();
}
#endif

#ifdef DISPLAY_LCD16X2
// + working   x not working   . waiting   - off
char healthChar(uint8_t st) { return st == HS_OK ? '+' : st == HS_FAIL ? 'x' : st == HS_OFF ? '-' : '.'; }

void drawBootPageLcd(const LinkHealth &h) {
  lcd.clear();
  char line[17];
  if (h.allUp) {
    lcd.setCursor(0, 0); lcd.print(h.note);
    lcd.setCursor(0, 1); lcd.print(F("Firmware v" FW_VERSION_NUM));
    return;
  }
  lcd.setCursor(0, 0);
  snprintf(line, sizeof(line), "E%c L%c Au%c En%c", healthChar(h.eth), healthChar(h.link), healthChar(h.auth), healthChar(h.enc));
  lcd.print(line);
  lcd.setCursor(0, 1);
  snprintf(line, sizeof(line), "A%c S1%c S2%c IO%c", healthChar(h.audio), healthChar(h.ser1), healthChar(h.ser2), healthChar(h.gpio));
  lcd.print(line);
}

void drawSecurityPageLcd() {
  lcd.clear();
  char line[17];
  uint8_t a = secAuthState(), e = secEncState();
  const char* aw = a == HS_OK ? "OK" : a == HS_FAIL ? "BAD" : a == HS_OFF ? "off" : "...";
  const char* ew = e == HS_OK ? "OK" : e == HS_FAIL ? "NO" : e == HS_OFF ? "off" : "...";
  lcd.setCursor(0, 0);
  snprintf(line, sizeof(line), "Auth:%-3s Enc:%s", aw, ew);
  lcd.print(line);
  lcd.setCursor(0, 1);
  snprintf(line, sizeof(line), "%.16s", secVerdict());
  lcd.print(line);
}
#endif

bool modeBtnRawLast = false; // active LOW via INPUT_PULLUP
unsigned long modeBtnLastChangeMs = 0;
bool modeBtnDebouncedState = false;
const unsigned long MODE_BTN_DEBOUNCE_MS = 30;

const char* displayPageName(DisplayPage p) {
  switch (p) {
    case PAGE_BOOT:     return "STATUS";          // v94 (v95: was STARTUP CHECK)
    case PAGE_SUMMARY:  return "SUMMARY";
    case PAGE_SECURITY: return "SECURITY";        // v94
    case PAGE_LINK_CHECK: return "LINK CHECK";
    case PAGE_LEVELS:    return "LEVELS";
    case PAGE_LINK:      return "LINK";
    case PAGE_AUDIO:     return "AUDIO";
    case PAGE_SERIAL:    return "SERIAL";
    case PAGE_DCN_MONITOR: return "DCN MONITOR";
    case PAGE_GPIO:      return "GPIO";
    case PAGE_DATA_RATE: return "DATA RATE";
    case PAGE_SCOPE_IN:  return "SCOPE (mic in)";
    case PAGE_SCOPE_OUT: return "SCOPE (net audio)";
    default:             return "?";
  }
}

void serviceModeButton() {
  bool raw = (digitalRead(PIN_MODE_BTN) == LOW);
  if (raw != modeBtnRawLast) {
    modeBtnRawLast = raw;
    modeBtnLastChangeMs = millis();
  }
  if ((millis() - modeBtnLastChangeMs) >= MODE_BTN_DEBOUNCE_MS) {
    if (raw && !modeBtnDebouncedState) { // debounced press edge — advance once per press, not per poll
      displayPage = (DisplayPage)((displayPage + 1) % DISPLAY_PAGE_COUNT);
      Log.print(F("Display: "));
      Log.println(displayPageName(displayPage));
    }
    modeBtnDebouncedState = raw;
  }
}

void serviceDisplay() {
#if !defined(DISPLAY_SSD1309) && !defined(DISPLAY_LCD16X2)
  return; // headless build — nothing to do
#else
  if (!displayEnabled) return; // //display,off — skip all drawing/writing entirely
  if (fwDisplayService()) return;   // v105: the FIRMWARE screen while an update runs
  unsigned long now = millis();

  // v94/v95: the STATUS and SECURITY pages' state, every pass (STATUS redraws when it changes)
  secHealthTrack();
  LinkHealth health;
  linkHealth(health);

  DisplaySnapshot cur;
  cur.page = displayPage; // advanced by serviceModeButton() on each press — no auto-rotation timer
  cur.linkUp = (Ethernet.linkStatus() == LinkON);
  cur.gwBad = gwUnreachable;
  cur.ip = Ethernet.localIP();
  cur.peerAlive = isLinkAlive();
  cur.ptt = pttInputActive;
  cur.audioTx = pttInputActive || toneActive || (unkeyPhase != UNKEY_PHASE_NONE);
  cur.cor = corOutputActive;
  cur.dcnConnected = cur.linkUp && dcnClient.connected();   // v97: down while Ethernet is unplugged
  cur.dcnAuthed = dcnAuthenticated;
  cur.dcnDataActive = (millis() - dcnLastActivityMs) < DCN_ACTIVITY_DISPLAY_MS;
  cur.ser2State = (!ser2Enabled || !ser2Uart()) ? 0 : (ser2Up && cur.linkUp) ? 2 : 1;
  cur.ser2DataActive = ser2Up && (millis() - ser2LastActivityMs) < DCN_ACTIVITY_DISPLAY_MS;
  cur.gpioIn1 = gpioIn1Active;
  cur.gpioIn2 = gpioIn2Active;
  cur.gpioOut1 = gpioOut1Active;
  cur.gpioOut2 = gpioOut2Active;
  cur.incomingCodec = lastIncomingCodec;
  cur.bootSig = linkHealthSig(health);   // v94
  cur.secSig = secPageSig();             // v94

  bool needsRedraw;
  if (cur.page == PAGE_SCOPE_IN || cur.page == PAGE_SCOPE_OUT) {
    // Live waveform pages: redraw on a fixed cadence rather than the
    // change-detection dirty flag below, since the trace is basically
    // always "different" every tick — change-detection would just mean
    // redrawing every single loop pass anyway. See SCOPE_REDRAW_INTERVAL_MS
    // for why it's throttled well below what would look visually smooth.
    needsRedraw = (cur.page != lastDrawn.page) || (now - lastScopeRedrawMs >= SCOPE_REDRAW_INTERVAL_MS);
    if (needsRedraw) lastScopeRedrawMs = now;
  } else {
    // Dirty-flag check: skip the redraw entirely if nothing relevant to
    // the CURRENT page has changed since we last drew it. Prevents
    // flicker on both display types from redrawing every loop iteration.
    needsRedraw = (cur.page != lastDrawn.page);
    if (!needsRedraw) {
      switch (cur.page) {
        case PAGE_SUMMARY:
          needsRedraw = (cur.linkUp != lastDrawn.linkUp) || (cur.gwBad != lastDrawn.gwBad) || (cur.peerAlive != lastDrawn.peerAlive) ||
                        (cur.audioTx != lastDrawn.audioTx) || (cur.cor != lastDrawn.cor) || (cur.incomingCodec != lastDrawn.incomingCodec) ||
                        (cur.dcnConnected != lastDrawn.dcnConnected) || (cur.dcnAuthed != lastDrawn.dcnAuthed) || (cur.dcnDataActive != lastDrawn.dcnDataActive) ||
                        (cur.gpioIn1 != lastDrawn.gpioIn1) || (cur.gpioIn2 != lastDrawn.gpioIn2) ||
                        (cur.gpioOut1 != lastDrawn.gpioOut1) || (cur.gpioOut2 != lastDrawn.gpioOut2);
          // TEMPORARY DIAGNOSTIC (v50): the GPIO debounce fix in v49 did
          // NOT stop the constant per-pass redraw -- wrong hypothesis.
          // Rather than guess again, print exactly which field(s)
          // actually differ, so the next log is unambiguous.
          if (instrumentationEnabled && needsRedraw) {
            Log.print(F("[DIAG] SUMMARY redraw trigger:"));
            if (cur.linkUp != lastDrawn.linkUp) Log.print(F(" linkUp"));
            if (cur.peerAlive != lastDrawn.peerAlive) Log.print(F(" peerAlive"));
            if (cur.audioTx != lastDrawn.audioTx) Log.print(F(" audioTx"));
            if (cur.cor != lastDrawn.cor) Log.print(F(" cor"));
            if (cur.incomingCodec != lastDrawn.incomingCodec) {
              Log.print(F(" incomingCodec("));
              Log.print(lastDrawn.incomingCodec);
              Log.print(F("->"));
              Log.print(cur.incomingCodec);
              Log.print(F(")"));
            }
            if (cur.dcnConnected != lastDrawn.dcnConnected) Log.print(F(" dcnConnected"));
            if (cur.dcnAuthed != lastDrawn.dcnAuthed) Log.print(F(" dcnAuthed"));
            if (cur.dcnDataActive != lastDrawn.dcnDataActive) Log.print(F(" dcnDataActive"));
            if (cur.gpioIn1 != lastDrawn.gpioIn1) Log.print(F(" gpioIn1"));
            if (cur.gpioIn2 != lastDrawn.gpioIn2) Log.print(F(" gpioIn2"));
            if (cur.gpioOut1 != lastDrawn.gpioOut1) Log.print(F(" gpioOut1"));
            if (cur.gpioOut2 != lastDrawn.gpioOut2) Log.print(F(" gpioOut2"));
            Log.println();
          }
          break;
        case PAGE_LINK:
          needsRedraw = (cur.linkUp != lastDrawn.linkUp) || (cur.gwBad != lastDrawn.gwBad) || (cur.ip != lastDrawn.ip) || (cur.peerAlive != lastDrawn.peerAlive);
          break;
        case PAGE_BOOT:       // v94
          needsRedraw = (cur.bootSig != lastDrawn.bootSig);
          break;
        case PAGE_SECURITY:   // v94: at most once a second (the packet counts tick with every heartbeat)
          needsRedraw = (cur.secSig != lastDrawn.secSig) && (now - lastSecDrawMs >= 1000 || (cur.secSig >> 20) != (lastDrawn.secSig >> 20));
          break;
        case PAGE_AUDIO:
          needsRedraw = (cur.ptt != lastDrawn.ptt) || (cur.audioTx != lastDrawn.audioTx) || (cur.cor != lastDrawn.cor);
          break;
        case PAGE_SERIAL:
          needsRedraw = (cur.dcnConnected != lastDrawn.dcnConnected) || (cur.dcnAuthed != lastDrawn.dcnAuthed) || (cur.dcnDataActive != lastDrawn.dcnDataActive) ||
                        (cur.ser2State != lastDrawn.ser2State) || (cur.ser2DataActive != lastDrawn.ser2DataActive);
          break;
        case PAGE_DCN_MONITOR:
          needsRedraw = dcnMonitorDirty &&
                        (!audioPathBusy() || (now - lastDcnMonitorDrawMs) >= DCN_MONITOR_AUDIO_REDRAW_MS);
          if (needsRedraw) {
            dcnMonitorDirty = false;
            lastDcnMonitorDrawMs = now;
          }
          break;
        case PAGE_GPIO:
          needsRedraw = (cur.gpioIn1 != lastDrawn.gpioIn1) || (cur.gpioIn2 != lastDrawn.gpioIn2) ||
                         (cur.gpioOut1 != lastDrawn.gpioOut1) || (cur.gpioOut2 != lastDrawn.gpioOut2);
          break;
        case PAGE_DATA_RATE:
        case PAGE_LINK_CHECK:   // v83
        case PAGE_LEVELS:       // v83
          // v81: once per completed 1-second //bitrate window -- the figures
          // only change then. oledSend() sends just the changed tiles.
          needsRedraw = (brWinSeq != lastRateDrawSeq);
          break;
        default:
          break;
      }
    }
  }
  if (!needsRedraw) return;
  if (cur.page == PAGE_SECURITY) lastSecDrawMs = now;   // v94
  if (cur.page == PAGE_DATA_RATE || cur.page == PAGE_LINK_CHECK || cur.page == PAGE_LEVELS) lastRateDrawSeq = brWinSeq;

#ifdef DISPLAY_SSD1309
  switch (cur.page) {
    case PAGE_BOOT:      drawBootPageSsd1309(health); break;      // v94
    case PAGE_SECURITY:  drawSecurityPageSsd1309(); break;        // v94
    case PAGE_SUMMARY:   drawConcisePageSsd1309(cur); break;
    case PAGE_LINK:       drawLinkPageSsd1309(cur); break;
    case PAGE_AUDIO:      drawAudioPageSsd1309(cur); break;
    case PAGE_SERIAL:     drawSerialPageSsd1309(cur); break;
    case PAGE_DCN_MONITOR: drawDcnMonitorSsd1309(); break;
    case PAGE_GPIO:       drawGpioPageSsd1309(cur); break;
    case PAGE_DATA_RATE:  drawDataRatePageSsd1309(); break;
    case PAGE_LINK_CHECK: drawLinkCheckPageSsd1309(); break;
    case PAGE_LEVELS:     drawLevelsPageSsd1309(); break;
    case PAGE_SCOPE_IN:   drawWaveformSsd1309(scopeInSamples, OPUS_TASK_FRAME_SAMPLES, "MIC IN", scopeGainIn); break;
    case PAGE_SCOPE_OUT:  drawWaveformSsd1309(scopeOutSamples, OPUS_TASK_FRAME_SAMPLES, "NET AUDIO", scopeGainOut); break;
    default: break;
  }
#endif
#ifdef DISPLAY_LCD16X2
  switch (cur.page) {
    case PAGE_BOOT:     drawBootPageLcd(health); break;     // v94
    case PAGE_SECURITY: drawSecurityPageLcd(); break;       // v94
    case PAGE_SUMMARY: drawConcisePageLcd(cur); break;
    case PAGE_LINK:     drawLinkPageLcd(cur); break;
    case PAGE_AUDIO:    drawAudioPageLcd(cur); break;
    case PAGE_SERIAL:   drawSerialPageLcd(cur); break;
    case PAGE_DCN_MONITOR: drawDcnMonitorLcd(); break;
    case PAGE_GPIO:     drawGpioPageLcd(cur); break;
    case PAGE_DATA_RATE: drawDataRatePageLcd(); break;
    case PAGE_LINK_CHECK: drawLinkCheckPageLcd(); break;
    case PAGE_LEVELS:   drawLevelsPageLcd(); break;
    case PAGE_SCOPE_IN:
    case PAGE_SCOPE_OUT:
      // A 2-line character LCD can't render a waveform -- SSD1309 only.
      lcd.clear();
      lcd.setCursor(0, 0);
      lcd.print(F("Scope: SSD1309"));
      lcd.setCursor(0, 1);
      lcd.print(F("display only"));
      break;
    default: break;
  }
#endif

  lastDrawn = cur;
#endif
}

// ============================================================================
// SETUP
// ============================================================================

void setup() {
  // v74: a 4 KB transmit buffer, so a long reply (//net, //help) goes into
  // RAM instead of blocking loop() while 115200 baud drains it (~250 ms
  // for //net). Must be set before Serial.begin().
  Serial.setTxBufferSize(4096);
  Serial.begin(115200);
  delay(200);
  // v73: one short banner; //version prints the full version string.
  Con.println(F("\n=== Sierra Radio Systems ROIP, firmware v" FW_VERSION_NUM " ==="));

  loadDcnConfig();
  recordResetReason(); // v82
  otaBootCheck();      // v103: a new firmware on trial, or back from one

  setupI2C();          // v88: before setupGpio(), so the I/O expander decides where the LEDs are
  setupIoExpander();
  setupGpio();
  setupDisplay(); // v69: moved up so the splash screen shows right at power-on (needs only I2C)
  // v72: mode button held through power-up -> Wi-Fi setup mode. Never
  // returns: it reboots when the settings are saved, on exit, or on timeout.
  if (configModeRequested()) runConfigPortal();
  setupEthernet();
  // I2S must start BEFORE the codec's power-up sequence, not after: the
  // ES8311 runs as an I2S slave, so its clock manager and VMID bias
  // charge-up need a stable MCLK/BCLK already present while they run.
  // Confirmed on the bench in bring-up test 4 (codec + I2S) — doing this
  // in the previous order (codec before I2S) left the codec silently
  // mis-initialized: no I2C error, just no audio.
  setupI2S();
  delay(10); // let MCLK/BCLK settle before the codec latches onto them
  setupCodec();
  setupOpus(); // no-op unless ROIP_HAVE_OPUS is defined and a real library is linked
  setupDcnUart();
  // (setupDisplay() now runs earlier, right after setupI2C() — v69 splash screen)

  audioUdp.begin(audioUdpPort);
  heartbeatUdp.begin(heartbeatUdpPort);
  gpioUdp.begin(gpioUdpPort);
  startDcnServer(dcnLocalPort); // binds to whatever was loaded from NVS (or the default)

  Log.println(F("=== Init complete, entering main loop ==="));
  Log.print(F("Boot took "));
  Log.print(millis());
  Log.println(F("ms"));
  Log.print(F("[DIAG] loop() task stack watermark at boot: "));
  Log.print(uxTaskGetStackHighWaterMark(NULL));
  Log.println(F(" bytes free (baseline)"));
  if (peerIP == IPAddress(0, 0, 0, 0) && peerHost.length() == 0) {
    Log.println(F("NOTE: no remote site IP set yet — this node will still accept an inbound"));
    Log.println(F("connection, but can't dial out until you run //remoteip,x.x.x.x"));
  }
  if (dcnPassword == DCN_DEFAULT_PASSWORD) {
    Log.println(F("NOTE: DCN link password is still the factory default — recommend changing"));
    Log.println(F("it per-site with //setpassword,yourpassword"));
  }
  printBootSummary(); // v72: short summary; //net still prints everything
  startLoopWatchdog(); // v82: last, so a slow boot (30 s DHCP wait) can't trip it
  linkReportAtMs = millis() + LINK_REPORT_DELAY_MS;
  consolePrompt();
}

// v82: why the board last started.
const char* resetReasonText(esp_reset_reason_t r) {
  switch (r) {
    case ESP_RST_POWERON:   return "power on";
    case ESP_RST_SW:        return "restart command (//reboot, setup or update)";
    case ESP_RST_PANIC:     return "CRASH (software exception)";
    case ESP_RST_INT_WDT:   return "WATCHDOG (interrupt)";
    case ESP_RST_TASK_WDT:  return "WATCHDOG (firmware stopped responding)";
    case ESP_RST_WDT:       return "WATCHDOG";
    case ESP_RST_BROWNOUT:  return "BROWNOUT (supply voltage dipped)";
    case ESP_RST_EXT:       return "reset pin";
    case ESP_RST_USB:       return "USB (flashing or serial port reset)";
    case ESP_RST_DEEPSLEEP: return "wake from sleep";
    default:                return "other";
  }
}

bool resetWasUnexpected(esp_reset_reason_t r) {
  return r == ESP_RST_PANIC || r == ESP_RST_INT_WDT || r == ESP_RST_TASK_WDT ||
         r == ESP_RST_WDT || r == ESP_RST_BROWNOUT;
}

void recordResetReason() {
  bootResetReason = esp_reset_reason();
  prefs.begin("roip", false);
  unexpectedRestarts = prefs.getUInt("rstcount", 0);
  if (resetWasUnexpected(bootResetReason)) {
    unexpectedRestarts++;
    prefs.putUInt("rstcount", unexpectedRestarts);
  }
  prefs.end();
}

// "3 d 04:12:09" / "04:12:09"
void fmtUptime(char* buf, size_t n, unsigned long ms) {
  unsigned long t = ms / 1000;
  unsigned long d = t / 86400;
  t %= 86400;
  if (d > 0) snprintf(buf, n, "%lu d %02lu:%02lu:%02lu", d, t / 3600, (t / 60) % 60, t % 60);
  else snprintf(buf, n, "%02lu:%02lu:%02lu", t / 3600, (t / 60) % 60, t % 60);
}

// v82: watch the loop task. Arduino's default watchdog (5 s, idle task on
// core 0 only) is widened to WDT_TIMEOUT_MS and the loop task is added.
void startLoopWatchdog() {
  esp_task_wdt_config_t cfg = {};
  cfg.timeout_ms = WDT_TIMEOUT_MS;
  cfg.idle_core_mask = (1 << 0); // keep watching core 0's idle task, as before
  cfg.trigger_panic = true;
  if (esp_task_wdt_reconfigure(&cfg) != ESP_OK) esp_task_wdt_init(&cfg);
  enableLoopWDT();
}

void setupGpio() {
  // R31 provides an external pull-up on this line already; INPUT_PULLUP
  // here is just defensive redundancy, not load-bearing.
  pinMode(PIN_PTT_INPUT, INPUT_PULLUP);

  pinMode(PIN_COR_OUTPUT, OUTPUT);
  digitalWrite(PIN_COR_OUTPUT, LOW);  // idle/inactive (J3 pin2 idles HIGH after inversion)

  pinMode(PIN_485_DIR, OUTPUT);
  digitalWrite(PIN_485_DIR, LOW);   // LOW = receive; confirm against SN75176 RE/DE polarity
  // PIN_DCN_IN / PIN_DCN_OUT are now driven by Serial1 (see setupDcnUart()),
  // not plain GPIO — DCN is a serial protocol, not a single logic line.

  // v87: on the next-generation board (//serialports,2) IO39/IO40 are the
  // channel 2 UART, not the Status/Link LEDs.
  if (uartCount < 2 && !mcpPresent) {
    pinMode(PIN_LED_STATUS, OUTPUT);
    pinMode(PIN_LED_LINK, OUTPUT);
    digitalWrite(PIN_LED_STATUS, LOW);
    digitalWrite(PIN_LED_LINK, LOW);
  }
  if (!mcpPresent) {   // v88: on the next-generation board the Traffic LED is on the expander
    pinMode(PIN_LED_STATE1, OUTPUT);
    digitalWrite(PIN_LED_STATE1, LOW);
  }

  pinMode(PIN_MODE_BTN, INPUT_PULLUP);

  // General-purpose GPIO pass-through — see pin map comments. No external
  // pull-up confirmed in the schematic like PTT_INPUT has (R31), so using
  // internal pull-up defensively; idle state assumed HIGH (active = low).
  pinMode(PIN_GPIO_IN_1, INPUT_PULLUP);
  pinMode(PIN_GPIO_IN_2, INPUT_PULLUP);
  pinMode(PIN_GPIO_OUT_1, OUTPUT);
  pinMode(PIN_GPIO_OUT_2, OUTPUT);
  // GPIO_OUT_1/2 now route through U3 (ULN2803A) — same buffer stage as
  // COR_OUTPUT — confirmed against the final schematic. That means HIGH
  // drives the buffer to sink (active), LOW is idle: same polarity as
  // COR_OUTPUT, opposite of what these pins would need if driven
  // directly. R49/R50 pull these lines to GND as a defined power-up-safe
  // idle state before firmware takes over.
  digitalWrite(PIN_GPIO_OUT_1, LOW); // idle/inactive
  digitalWrite(PIN_GPIO_OUT_2, LOW);
}

void setupI2C() {
  Wire.begin(PIN_I2C_SDA, PIN_I2C_SCL, 400000);
}

// ---- v88: MCP23017 I/O expander (next-generation board) ----
bool mcpWrite(uint8_t reg, uint8_t val) {
  Wire.beginTransmission(MCP23017_ADDR);
  Wire.write(reg);
  Wire.write(val);
  bool ok = Wire.endTransmission() == 0;
  if (!ok) mcpI2cErrors++;
  return ok;
}
int mcpRead(uint8_t reg) {
  Wire.beginTransmission(MCP23017_ADDR);
  Wire.write(reg);
  if (Wire.endTransmission(false) != 0) { mcpI2cErrors++; return -1; }
  if (Wire.requestFrom((uint8_t)MCP23017_ADDR, (uint8_t)1) != 1) { mcpI2cErrors++; return -1; }
  return Wire.read();
}
// The DIP switch, ON = 1 (bit 0 = switch 1). -1 if it can't be read.
int readDipSwitch() {
  if (!mcpPresent) return -1;
  int v = mcpRead(MCP_REG_GPIOB);
  return v < 0 ? -1 : (uint8_t)~v;
}
uint8_t mcpLedLevels(uint8_t bits) { return MCP_LED_ACTIVE_HIGH ? bits : (uint8_t)~bits; }

void setupIoExpander() {
  // Is it there, and is it an MCP23017 (a register that reads back)?
  Wire.beginTransmission(MCP23017_ADDR);
  if (Wire.endTransmission() != 0) return;
  if (!mcpWrite(MCP_REG_IPOLB, 0xA5) || mcpRead(MCP_REG_IPOLB) != 0xA5) {
    Con.println(F("[IOX] something answers at I2C 0x20 but isn't an MCP23017 -- ignored"));
    return;
  }
  mcpWrite(MCP_REG_IPOLB, 0x00);              // port B reads as it is
  mcpWrite(MCP_REG_OLATA, mcpLedLevels(0));   // LEDs off before they become outputs
  mcpWrite(MCP_REG_IODIRA, 0x00);             // port A: LED outputs
  mcpWrite(MCP_REG_IODIRB, 0xFF);             // port B: DIP switch inputs
  mcpWrite(MCP_REG_GPPUB, 0xFF);              // internal pull-ups too (the board has 10k)
  mcpPresent = true;
  mcpLedWritten = 0;
  dipBootValue = readDipSwitch();
  if (!uartsExplicit) uartCount = 2;          // the next-generation board has both UARTs
  Con.print(F("[IOX] MCP23017 at 0x20: next-generation board -- LEDs on the expander, DIP switch "));
  if (dipBootValue < 0) Con.println(F("not readable"));
  else {
    for (int i = 0; i < 8; i++) Con.print((dipBootValue >> i) & 1 ? '1' : '0');
    Con.println(F(" (switches 1-8, 1 = ON)"));
  }
}

// One LED, on whichever board this is. The expander is written only when
// something changed (at most a few writes a second, for the Traffic blink).
void ledSet(uint8_t which, bool on) {
  if (mcpPresent) {
    uint8_t bit = (uint8_t)(1 << (which + 1));   // LED_NETWORK = GPA1 ... LED_GPIO_OUT2 = GPA7
    if (on) mcpLedBits |= bit; else mcpLedBits &= (uint8_t)~bit;
    if (mcpLedWritten != mcpLedBits && mcpWrite(MCP_REG_OLATA, mcpLedLevels(mcpLedBits))) mcpLedWritten = mcpLedBits;
    return;
  }
  // Rev 1 board: Status/Link on IO39/IO40 (unless those are channel 2's UART), Connect on IO21.
  switch (which) {
    case LED_NETWORK: if (uartCount < 2) digitalWrite(PIN_LED_STATUS, on ? HIGH : LOW); break;
    case LED_LINK:    if (uartCount < 2) digitalWrite(PIN_LED_LINK, on ? HIGH : LOW); break;
    case LED_TRAFFIC: digitalWrite(PIN_LED_STATE1, on ? HIGH : LOW); break;
    default: break;   // no GPIO LEDs on the Rev 1 board
  }
}

// Shared by the initial boot attempt and every background retry.
// bootTimeoutMs/bootResponseTimeoutMs bound how long a DHCP attempt can
// block for -- callers pick a long bound at boot (we've got nowhere
// else to be yet) and a short one for retries from loop() (audio/DCN
// are already running and shouldn't stall for long). Static-config
// mode never blocks meaningfully either way.
//
// Checks physical link status BEFORE ever calling Ethernet.begin() for
// DHCP. Ethernet.begin() doesn't check this itself -- given no cable at
// all, it still runs its full DHCPDISCOVER/OFFER/REQUEST/ACK retry cycle
// blind, blocking for the entire timeout regardless of whether anything
// could possibly answer. Without this check, "no cable at boot" and "no
// cable after being unplugged mid-run" looked completely different: the
// unplug case reflects on the LEDs within one loop() pass (linkStatus()
// is a fast direct PHY read), while the boot case sat dead through the
// whole blocking DHCP timeout first. Skipping straight to static config
// when there's no link makes both cases behave identically -- the
// up-to-timeoutMs wait is now only spent when a cable is actually
// present and DHCP is just slow to answer.
// Every outbound UDP send (audio, control packets, heartbeat, GPIO) goes
// to a specific peerIP -- and EthernetUDP::endPacket() on this library,
// same as Ethernet.begin() and EthernetClient::connect() before it,
// doesn't check physical link status itself. With no cable, it still
// attempts ARP resolution for peerIP and blocks (~1.6s observed) waiting
// on a reply that can't arrive. There are four separate send call sites
// (sendAudioFrame, sendControlPacket, the heartbeat send, the GPIO
// send); this one helper is used at all four so there's a single place
// to keep it right, rather than patching each site separately.
bool ethernetLinkOk() {
  return Ethernet.linkStatus() == LinkON;
}

// v74: true unless the gateway guard is pausing outbound traffic.
bool netSendAllowed() {
  return !gwUnreachable || (long)(millis() - gwPauseUntilMs) >= 0;
}

// The address the W5500 must reach first to get to the peer: the peer
// itself when it's on this subnet, otherwise the gateway.
IPAddress nextHopToPeer() {
  uint32_t me = (uint32_t)Ethernet.localIP();
  uint32_t mask = (uint32_t)Ethernet.subnetMask();
  uint32_t peer = (uint32_t)peerIP;
  return ((me & mask) == (peer & mask)) ? peerIP : Ethernet.gatewayIP();
}

void gwSendFailed(unsigned long blockedMs) {
  unsigned long now = millis();
  gwFailedSends++;
  gwPauseUntilMs = now + GW_PAUSE_MS;
  if (gwUnreachable) return; // already reported; just extend the pause
  gwUnreachable = true;
  gwBadSinceMs = now;
  faultLogAdd(FAULT_GW_DOWN, blockedMs, nullptr);
  // A configuration problem, so say it even with //console,off -- once
  // per episode, and not over a //setup question.
  if (!consoleSetupActive()) {
    IPAddress hop = nextHopToPeer();
    Con.println();
    Con.print(F("[NET] No answer from "));
    Con.print(hop == peerIP ? F("the remote board ") : F("the gateway "));
    Con.print(hop);
    Con.println(F(" -- nothing can be sent to the remote site."));
    Con.println(F("[NET] Check this board's IP, netmask and gateway (//net), or run //setup."));
    Con.println(F("[NET] Outbound traffic is paused and retried every 10 s."));
  }
}

void gwSendOk() {
  gwEverOk = true;
  if (!gwUnreachable) return;
  gwUnreachable = false;
  faultLogAdd(FAULT_GW_OK, 0, nullptr);
  if (!consoleSetupActive()) {
    Con.print(F("[NET] Gateway answering again after "));
    Con.print((millis() - gwBadSinceMs) / 1000);
    Con.println(F(" s -- traffic to the remote site resumed."));
  }
}

// v74: every UDP send to the peer goes through here (audio, control
// packets, heartbeat, GPIO). Returns true if the packet went out.
// v76: data rate accounting -- see DATA RATE ACCOUNTING near the top.
void brCount(int cls, bool tx, uint32_t payload, uint32_t hdr) {
  if (cls < 0 || cls >= BR_COUNT) return;
  int d = tx ? 0 : 1;
  uint32_t ip = payload + hdr;
  uint32_t eth = ip + BR_ETH_HDR;
  if (eth < BR_ETH_MIN) eth = BR_ETH_MIN;
  brPkts[d][cls]++;
  brPayload[d][cls] += payload;
  brIp[d][cls] += ip;
  brEth[d][cls] += eth;
}

int brClassForPort(uint16_t port) {
  if (port == audioUdpPort) return BR_AUDIO;
  if (port == heartbeatUdpPort) return BR_HB;
  if (port == gpioUdpPort) return BR_GPIO;
  return -1;
}

// v84: the port actually used to reach the remote for stream `cls` (BR_AUDIO,
// BR_HB, BR_GPIO): the port its packets come from, while fresh.
uint16_t peerSendPort(int cls, uint16_t configured) {
  configured = (uint16_t)(configured + foPortOfs); // v91: site #2's port block
  if (cls < 0 || cls > 2 || learnedPort[cls] == 0) return configured;
  if (millis() - learnedPortMs[cls] > LEARNED_PORT_TTL_MS) { learnedPort[cls] = 0; return configured; }
  return learnedPort[cls];
}

// v84: called for every packet received on a stream.
void notePeerSource(int cls, IPAddress from, uint16_t fromPort, uint16_t configured) {
  if (cls < 0 || cls > 2 || from != peerIP) return;
  configured = (uint16_t)(configured + foPortOfs); // v91
  if (fromPort == configured) { learnedPort[cls] = 0; return; }
  if (learnedPort[cls] != fromPort) {
    Log.printf("[LINK] Remote's %s packets arrive from port %u (its router rewrites ports) -- replying there\n",
               cls == 0 ? "audio" : (cls == 1 ? "heartbeat" : "GPIO"), (unsigned)fromPort);
  }
  learnedPort[cls] = fromPort;
  learnedPortMs[cls] = millis();
}

bool udpSendToPeer(EthernetUDP &udp, uint16_t port, const uint8_t* buf, size_t len) {
  if (peerIP == IPAddress(0, 0, 0, 0)) return false;
  if (!ethernetLinkOk()) return false;
  if (!netSendAllowed()) return false;
  int cls = brClassForPort(port);
  // v91: seal everything but //looptest echoes; nothing goes out before a session
  if (secOn() && !(len > 0 && buf[0] == ECHO_MARK)) {
    int ch = (cls == BR_AUDIO) ? RSL_CH_AUDIO : (cls == BR_HB) ? RSL_CH_HB : (cls == BR_GPIO) ? RSL_CH_GPIO : -1;
    if (ch < 0 || !secSess.up) return false;
    uint32_t us0 = micros();
    int n = rsl_seal(&secSess, ch, buf, (int)len, secTxBuf, sizeof(secTxBuf));
    secNoteUs(micros() - us0);
    if (n < 0) return false;
    buf = secTxBuf;
    len = (size_t)n;
  }
  unsigned long t0 = millis();
  udp.beginPacket(peerIP, peerSendPort(cls, port));
  udp.write(buf, len);
  int ok = udp.endPacket();
  unsigned long dt = millis() - t0;
  if (!ok || dt >= GW_BLOCK_MS) {
    gwSendFailed(dt);
    return false;
  }
  gwSendOk();
  brCount(cls, true, (uint32_t)len, BR_UDP_HDR);
  return true;
}

void attemptEthernetConnect(unsigned long dhcpTimeoutMs, unsigned long dhcpResponseTimeoutMs) {
  bool linkPresent = (Ethernet.linkStatus() == LinkON);

  if (useDhcp && linkPresent) {
    Log.print(F("Starting Ethernet via DHCP... "));
    if (Ethernet.begin(macAddress, dhcpTimeoutMs, dhcpResponseTimeoutMs) == 0) {
      Log.println(F("DHCP failed, falling back to static config"));
      // Using the gateway as the DNS server too — simplification, fine
      // for a private/isolated network without real DNS needs. Add a
      // dedicated //dns command later if that stops being true.
      Ethernet.begin(macAddress, staticIP, (staticDns == IPAddress(0, 0, 0, 0)) ? staticGateway : staticDns, staticGateway, staticNetmask);
      dhcpLeaseActive = false;
    } else {
      dhcpLeaseActive = true;
    }
  } else {
    if (useDhcp && !linkPresent) {
      Log.print(F("No Ethernet link detected, skipping DHCP for now, using static config... "));
    } else {
      Log.print(F("DHCP disabled, using static config... "));
    }
    Ethernet.begin(macAddress, staticIP, (staticDns == IPAddress(0, 0, 0, 0)) ? staticGateway : staticDns, staticGateway, staticNetmask);
    dhcpLeaseActive = false;
  }

  if (Ethernet.hardwareStatus() == EthernetNoHardware) {
    Log.println(F("ERROR: W5500 not detected — check SPI wiring/CS/RST"));
  }

  // //dns override also replaces a DHCP-supplied DNS server.
  if (staticDns != IPAddress(0, 0, 0, 0)) Ethernet.setDnsServerIP(staticDns);

  Log.print(F("IP address: "));
  Log.println(Ethernet.localIP());
}

void setupEthernet() {
  SPI.begin(PIN_WIZ_SCK, PIN_WIZ_MISO, PIN_WIZ_MOSI, PIN_WIZ_CS);

  pinMode(PIN_WIZ_RST, OUTPUT);
  digitalWrite(PIN_WIZ_RST, LOW);
  delay(10);
  digitalWrite(PIN_WIZ_RST, HIGH);
  delay(50);

  Ethernet.init(PIN_WIZ_CS);

  // Bounded so a dead/unplugged cable at power-up can't hold up the rest
  // of setup() (codec, DCN, display, UDP sockets) for the library's full
  // default DHCP timeout. If link is still down after this, the device
  // finishes booting anyway and Ethernet keeps retrying in the
  // background (see serviceEthernetRetry()).
  attemptEthernetConnect(ETH_BOOT_TIMEOUT_MS, ETH_BOOT_RESPONSE_TIMEOUT_MS);
  lastEthRetryMs = millis();
  lastDhcpUpgradeMs = millis();
  ethLinkWasUp = (Ethernet.linkStatus() == LinkON); // boot already tried DHCP with this link
}

// Called every loop() pass. Two reasons to actually do anything here,
// both rate-limited to once per ETH_RETRY_INTERVAL_MS via lastEthRetryMs:
//   1. Link is down -- keep retrying. Cheap when there's still no
//      cable (attemptEthernetConnect()'s own link check skips straight
//      to a near-instant static re-apply); only does real DHCP work
//      once a cable actually reappears.
//   2. Link is up but we're sitting on the static fallback rather than
//      a real DHCP lease (dhcpLeaseActive false) -- e.g. booted with no
//      cable, so DHCP was skipped, and the cable's since been plugged
//      in. Retry DHCP to try to upgrade off the static fallback IP.
// Once on a real DHCP lease (or intentionally static-only, useDhcp
// false) with the link up, this is a fast no-op every pass.
bool audioPathBusy() {
  return pttInputActive || corOutputActive || toneActive || (unkeyPhase != UNKEY_PHASE_NONE) ||
         (lastRemotePacketMs != 0 && (millis() - lastRemotePacketMs) < DHCP_UPGRADE_AUDIO_IDLE_MS);
}

void serviceEthernetRetry() {
  bool linkUp = (Ethernet.linkStatus() == LinkON);
  if (linkUp && !ethLinkWasUp) dhcpUpgradePending = true; // cable (re)plugged
  ethLinkWasUp = linkUp;

  unsigned long now = millis();

  if (!linkUp) {
    // Link down: cheap -- attemptEthernetConnect() skips DHCP without a
    // link and just re-applies static config.
    if (now - lastEthRetryMs < ETH_RETRY_INTERVAL_MS) return;
    lastEthRetryMs = now;
    Log.println(F("Ethernet link down — retrying..."));
    attemptEthernetConnect(ETH_RETRY_TIMEOUT_MS, ETH_RETRY_RESPONSE_TIMEOUT_MS);
    return;
  }

  bool needsDhcpUpgrade = useDhcp && !dhcpLeaseActive;
  if (!needsDhcpUpgrade) {
    dhcpUpgradePending = false;
    return; // fully fine, nothing to do
  }

  // Link up on the static fallback. Attempt the (blocking) DHCP upgrade
  // only on a fresh link-up or after the long interval, and only while
  // the audio path is idle.
  bool due = dhcpUpgradePending || (now - lastDhcpUpgradeMs >= DHCP_UPGRADE_INTERVAL_MS);
  if (!due || audioPathBusy()) return;
  if (now - lastEthRetryMs < ETH_RETRY_INTERVAL_MS) return; // never more often than this regardless
  lastEthRetryMs = now;
  lastDhcpUpgradeMs = now;
  dhcpUpgradePending = false;

  Log.println(F("Ethernet link up on static fallback — retrying DHCP (audio idle)..."));
  attemptEthernetConnect(ETH_RETRY_TIMEOUT_MS, ETH_RETRY_RESPONSE_TIMEOUT_MS);
}

// Called every loop() pass. Ethernet.maintain() is cheap when there's
// nothing to do -- it just checks the DHCP lease timer internally and
// returns immediately until renewal is actually due. BUT: gated on
// dhcpLeaseActive, not just the useDhcp config flag -- useDhcp only
// means "DHCP is configured," not "a lease was actually obtained."
// Calling maintain() when DHCP was attempted and FAILED (e.g. cable
// unplugged at boot, so we fell back to static) was a real bug: the
// library's internal DHCP state still thinks a lease attempt is
// outstanding, so maintain() periodically re-enters the blocking
// DHCP request/retry logic with no server ever able to answer it --
// stalling loop() (and therefore the Status LED blink, which is later
// in the same loop() pass) for several seconds at a time. Only a
// successful DHCP grant (tracked by attemptEthernetConnect()) sets
// dhcpLeaseActive, so this now stays a true no-op under static config
// AND under a failed/never-attempted DHCP lease.
void serviceDhcpMaintain() {
  if (!useDhcp || !dhcpLeaseActive) return;
  // v65: Ethernet.maintain() blocks while a renewal is in progress (a few
  // ms with a healthy server, up to the DHCP timeout without one). Renewal
  // falls due at half the lease, so there are hours of margin -- just wait
  // for a moment when no audio is flowing. The library tracks elapsed
  // lease time from millis(), so skipped calls don't lose any accounting.
  // v74: except during very long continuous audio (a repeater link held up
  // for hours), where waiting could let a short lease expire. After
  // DHCP_LONG_AUDIO_MS of nonstop audio, maintain() runs anyway: a renewal
  // takes a few ms with a working DHCP server, which the jitter buffer
  // absorbs. (If the server doesn't answer, the renewal blocks until the
  // DHCP timeout -- the same as it always has when audio is idle.)
  static unsigned long audioBusySinceMs = 0;
  if (audioPathBusy()) {
    unsigned long now = millis();
    if (audioBusySinceMs == 0) audioBusySinceMs = now;
    if (now - audioBusySinceMs < DHCP_LONG_AUDIO_MS) return;
  } else {
    audioBusySinceMs = 0;
  }

  int rc = Ethernet.maintain();
  if (rc != 0) faultLogAdd(FAULT_DHCP, rc, nullptr);
  switch (rc) {
    case 1: Log.println(F("DHCP renew failed — keeping old lease until it expires")); break;
    case 2: Log.println(F("DHCP lease renewed")); break;
    case 3: Log.println(F("DHCP rebind failed — address may go stale")); dhcpLeaseActive = false; break;
    case 4: Log.println(F("DHCP lease rebound")); break;
    default: break; // 0: nothing due yet, most calls land here
  }
}

void setupCodec() {
  // KNOWN HARDWARE ISSUE (confirmed on the bench during signal-generator
  // bring-up testing, test 05): the analog audio output shows a periodic
  // spike/ringing. Two firmware-side causes were tested and ruled out
  // (I2S DMA underrun -- see dma_buf_count above; mic/ADC-path analog
  // crosstalk -- ADC was fully powered down and the spike persisted). A
  // two-channel scope capture (audio out vs. SCLK) showed the ringing
  // lines up exactly with SCLK edges: this is digital clock feedthrough
  // into the analog output, i.e. a PCB layout/ground-return issue, not
  // something fixable in this file. Next board rev: route the audio
  // output away from SCLK/BCLK/MCLK and give it its own clean ground
  // return to a single star point. Bench mitigation in the meantime: an
  // RC low-pass filter on the audio output.
  //
  // Verified against ES8311 User Guide Rev1.11 (Everest Semiconductor).
  // Real bugs this fixed versus the earlier placeholder sequence:
  //   1. CSM_ON (reg 0x00 bit7) was never set — the chip's internal state
  //      machine stayed in power-down the whole time. Nothing downstream
  //      of that would have worked no matter what else was configured.
  //   2. SDP word length was left at the 24-bit default while our I2S
  //      config uses 16-bit samples — word length mismatch between the
  //      codec and the ESP32-S3's I2S peripheral.
  //   3. ADC_VOLUME and DAC_VOLUME both reset to 0x00 (-95.5dB, i.e.
  //      effectively muted) and were never touched — audio would have
  //      been near-silent even with everything else correct.
  //
  // Reset sequence (per section 9.1's documented procedure):
  codecWriteReg(0x00, 0x1F); // assert all resets, CSM_ON=0 (matches POR default, written explicitly)
  delay(5);
  codecWriteReg(0x00, 0x80); // CSM_ON=1 (power up state machine), MSC=0 (slave mode — ESP32 is I2S master), all resets cleared

  // Clock manager: MCLK from MCLK pin, MCLK/BCLK digital clocks on, AND
  // the analog ADC/DAC clocks on (bits 1:0). 0x3C leaves those analog
  // clocks off and silences the DAC entirely with no I2C error to flag
  // it — confirmed on the bench in bring-up test 4; 0x3F is the value
  // that actually produced audio.
  codecWriteReg(0x01, 0x3F); // MCLK_SEL=0(from MCLK pin) MCLK_INV=0 MCLK_ON=1 BCLK_ON=1 CLKADC_ON=1 CLKDAC_ON=1 ADC_ANA_CLK_ON=1 DAC_ANA_CLK_ON=1

  // Clock dividers: ASSUMES the ESP32-S3 I2S peripheral's APLL produces
  // MCLK = 256 x LRCK (4.096MHz at our 16kHz SAMPLE_RATE) — the common
  // ESP-IDF default, but NOT verified with a scope on real hardware yet.
  // At a 256x ratio, per the datasheet's own frequently-used-config table
  // (12.288MHz/48kHz row, same 256x ratio), registers 0x02-0x05 all stay
  // at their power-on-reset defaults — no writes needed. If the actual
  // MCLK/LRCK ratio turns out different once you check it, recompute
  // DIV_PRE/MULT_PRE (reg 0x02) and DIV_CLKADC/DIV_CLKDAC (reg 0x05)
  // using the datasheet's formulas in section 8.4/8.5.

  // Serial data port: I2S format, 16-bit word length (matches our
  // I2S_BITS_PER_SAMPLE_16BIT config) on both the DAC-in and ADC-out sides.
  codecWriteReg(0x09, 0x0C); // SDP_IN:  left ch, unmute, normal polarity, 16-bit, I2S
  codecWriteReg(0x0A, 0x0C); // SDP_OUT: unmute, normal polarity, 16-bit, I2S

  // Power up: VMID fast-charge briefly, then settle to normal operation.
  codecWriteReg(0x0D, 0x07); // PDN_ANA/IBIASGEN/ADCBIASGEN/ADCVREFGEN/DACVREFGEN=0(enabled), PDN_VREF=1(enabled), VMIDSEL=11(fast charge)
  delay(20);                 // let VMID settle before switching to normal operation
  codecWriteReg(0x0D, 0x06); // same enables, VMIDSEL=10(normal operation)
  codecWriteReg(0x0E, 0x0A); // PDN_PGA=0(enabled), PDN_MOD=0(ADC modulator enabled), RST_MOD=0(not reset)
  // Register 0x12 (PDN_DAC, bit1) enables the DAC block per the block
  // diagram, but its full bit layout isn't in the datasheet excerpt I
  // have — writing 0x00 assumes the undocumented bits' reset default is
  // already 0. Worth confirming against a full register map if DAC
  // output doesn't come up cleanly.
  codecWriteReg(0x12, 0x00);
  // Register 0x14 (DMIC_ON/LINSEL/PGAGAIN): base value 0x10 selects analog
  // MIC1P/MIC1N input with the correct DMIC_ON/LINSEL bits for this
  // schematic; only the lower nibble (PGAGAIN[3:0]) varies with the
  // //inputlevel setting below -- see applyMicInputLevel().
  applyMicInputLevel();

  // Codec EQ always bypassed; v76 emphasis runs in software (afDesignAll()).
  applyEmphasisMode();

  applyAudioLevels(); // sets ADC/DAC gain from rxAudioLevel/txAudioLevel (already loaded by now)
  codecWriteReg(ES8311_REG_DAC_MUTE, 0x00);   // v98: start unmuted; the idle mute takes over from the first frames
  dacMuted = false;
  dacLastSoundMs = millis();
  Log.println(F("ES8311 init sequence sent (verified against ES8311 User Guide Rev1.11)"));
}

void codecWriteReg(uint8_t reg, uint8_t val) {
  Wire.beginTransmission(ES8311_I2C_ADDR);
  Wire.write(reg);
  Wire.write(val);
  uint8_t err = Wire.endTransmission();
  if (err != 0) {
    Log.printf("ES8311 I2C write failed (reg 0x%02X, err %d)\n", reg, err);
  }
}

// ADC_VOLUME (reg 0x17) and DAC_VOLUME (reg 0x32) are both confirmed from
// the datasheet: 0x00 = -95.5dB, 0.5dB/step, 0xBF = 0dB (unity), 0xFF =
// +32dB. Mapped so 50% (the default) lands exactly on 0xBF/0dB — 0-50%
// covers -95.5dB to 0dB, 50-100% covers 0dB to +32dB. This is a
// deliberate design choice (0dB unity as the sensible middle ground),
// not something implied by the register itself — flagging it as such.
#define ES8311_REG_ADC_VOLUME 0x17
#define ES8311_REG_DAC_VOLUME 0x32
#define ES8311_VOL_REG_UNITY 0xBF

uint8_t audioLevelToRegValue(uint8_t levelPct) {
  if (levelPct > 100) levelPct = 100;
  if (levelPct <= 50) {
    return (uint8_t)((uint16_t)levelPct * ES8311_VOL_REG_UNITY / 50);
  } else {
    uint16_t span = 255 - ES8311_VOL_REG_UNITY;
    return (uint8_t)(ES8311_VOL_REG_UNITY + (uint16_t)(levelPct - 50) * span / 50);
  }
}

void applyAudioLevels() {
  codecWriteReg(ES8311_REG_ADC_VOLUME, audioLevelToRegValue(rxAudioLevel));
  codecWriteReg(ES8311_REG_DAC_VOLUME, audioLevelToRegValue(txAudioLevel));
}

// ES8311 PGA gain (register 0x14, PGAGAIN[3:0]) -- analog front-end gain
// on the MIC1P/MIC1N input, separate from and upstream of the digital
// ADC_VOLUME gain applyAudioLevels() controls above. Datasheet/observed
// register table: 0x10=0dB through 0x1A=30dB in eleven 3dB steps (one
// register count per 3dB) -- confirmed against a working ES8311 driver's
// register values, not just inferred. micInputLevelDb is snapped to the
// nearest 3dB step before being applied so what //net reports always
// matches what's actually in the register.
#define ES8311_REG_MIC_PGA     0x14
#define ES8311_MIC_PGA_BASE    0x10 // 0dB, also selects analog MIC1P/MIC1N input (DMIC_ON/LINSEL bits)

void applyMicInputLevel() {
  uint8_t steps = (uint8_t)((micInputLevelDb + 1) / 3); // round to nearest 3dB step, clamp below
  if (steps > 10) steps = 10; // 10 steps * 3dB = 30dB, the PGA's documented max
  codecWriteReg(ES8311_REG_MIC_PGA, ES8311_MIC_PGA_BASE + steps);
}

// Full-byte register values for each EQ bypass state (bypass=flat is the
// power-on-reset default for both, confirmed against the datasheet).
// v89: bit 5 (ADC_HPF) set, so the ADC's high-pass actually runs and takes
// out the ADC's own DC offset. Before v89 it was written frozen (0x4C), which
// let the offset -- multiplied by the PGA and ADC_VOLUME gain -- go to the
// network: about 15 % of full scale on one board. HPFS1/HPFS2 = 0x0A, the
// coefficients Espressif's ES8311 driver uses: a few Hz, far below the
// voice band and sub-audible tones.
#define ES8311_REG_ADC_HPF1    0x1B
#define ES8311_ADC_HPFS1       0x0A // ADC_HPFS1 = 10
#define ES8311_REG_ADC_EQ_CTRL 0x1C
#define ES8311_ADC_EQ_BYPASS   0x6A // ADC_EQBYPASS=1 (matches POR default), ADC_HPF=1 (running), HPFS2=10
#define ES8311_ADC_EQ_ENABLED  0x2A // same, but ADC_EQBYPASS=0

#define ES8311_REG_DAC_EQ_CTRL 0x37
#define ES8311_DAC_EQ_BYPASS   0x08 // DAC_EQBYPASS=1 (matches POR default), ramp rate disabled
#define ES8311_DAC_EQ_ENABLED  0x00 // same, but DAC_EQBYPASS=0

// v76: emphasis now runs in software (see AUDIO FILTERS / afDesignAll()).
// The codec's own EQ blocks are always left bypassed (their power-on
// default) so the two can never stack.
void applyEmphasisMode() {
  codecWriteReg(ES8311_REG_ADC_HPF1, ES8311_ADC_HPFS1);     // v89
  codecWriteReg(ES8311_REG_ADC_EQ_CTRL, ES8311_ADC_EQ_BYPASS); // v89: EQ bypassed, ADC high-pass ON
  codecWriteReg(ES8311_REG_DAC_EQ_CTRL, ES8311_DAC_EQ_BYPASS);
  afDesignAll();
}

// ============================================================================
// AUDIO FILTERS (v76) -- design and run. See the settings block near the
// audio config for what each filter is for. Transposed direct form II,
// single-precision float: 160 samples x up to 3 sections per path is a
// few microseconds of FPU time per 10 ms frame.
// ============================================================================

// H(s) = (nb1*s + nb0) / (na1*s + na0) -> digital, bilinear transform.
void afDesignFirstOrder(AfFirstOrder &f, float nb1, float nb0, float na1, float na0) {
  const float K = 2.0f * (float)SAMPLE_RATE;
  float A0 = na0 + na1 * K;
  f.b0 = (nb0 + nb1 * K) / A0;
  f.b1 = (nb0 - nb1 * K) / A0;
  f.a1 = (na0 - na1 * K) / A0;
  f.z1 = 0.0f;
}

float afFirstOrderMag(const AfFirstOrder &f, float hz) {
  float w = 2.0f * PI * hz / (float)SAMPLE_RATE;
  float c = cosf(w), sn = sinf(w);
  float nr = f.b0 + f.b1 * c, ni = -f.b1 * sn;
  float dr = 1.0f + f.a1 * c, di = -f.a1 * sn;
  return sqrtf((nr * nr + ni * ni) / (dr * dr + di * di));
}

void afScaleFirstOrder(AfFirstOrder &f, float g) {
  f.b0 *= g;
  f.b1 *= g;
}

// RBJ cookbook biquad, high-pass or low-pass.
void afDesignBiquad(AfBiquad &b, float f0, float q, bool highPass) {
  float w = 2.0f * PI * f0 / (float)SAMPLE_RATE;
  float c = cosf(w);
  float alpha = sinf(w) / (2.0f * q);
  float a0 = 1.0f + alpha;
  if (highPass) {
    b.b0 = (1.0f + c) * 0.5f / a0;
    b.b1 = -(1.0f + c) / a0;
  } else {
    b.b0 = (1.0f - c) * 0.5f / a0;
    b.b1 = (1.0f - c) / a0;
  }
  b.b2 = b.b0;
  b.a1 = -2.0f * c / a0;
  b.a2 = (1.0f - alpha) / a0;
  b.z1 = b.z2 = 0.0f;
}

float afBiquadRun(AfBiquad &b, float x) {
  float y = b.b0 * x + b.z1;
  b.z1 = b.b1 * x - b.a1 * y + b.z2;
  b.z2 = b.b2 * x - b.a2 * y;
  return y;
}

float afFirstOrderRun(AfFirstOrder &f, float x) {
  float y = f.b0 * x + f.z1;
  f.z1 = f.b1 * x - f.a1 * y;
  return y;
}

// Long silence decays filter state into denormals, which are slow; zero them.
float afFlush(float v) { return (fabsf(v) < 1.0e-12f) ? 0.0f : v; }

void afResetInput() {
  for (int i = 0; i < 2; i++) rxHpf[i].z1 = rxHpf[i].z2 = 0.0f;
  for (int i = 0; i < PLF_SECTIONS; i++) plf[i].z1 = plf[i].z2 = 0.0f; // v90
  rxEmph.z1 = 0.0f;
}

void afResetOutput() {
  txEmph.z1 = 0.0f;
  for (int i = 0; i < PLF_SECTIONS; i++) plfOut[i].z1 = plfOut[i].z2 = 0.0f; // v100
  for (int i = 0; i < 2; i++) txLpf[i].z1 = txLpf[i].z2 = 0.0f;
}

// v78: one first-order emphasis section, either direction.
//   EMPH_DE:  1 / (1 + s*tau), unity at 1 kHz.
//   EMPH_PRE: (1 + s*tau) / (1 + s*tauPole), unity at 3 kHz so it can't clip.
//   EMPH_FLAT: designed as pre-emphasis but never run (cheap, keeps state sane).
void afDesignEmph(AfFirstOrder &f, uint8_t mode) {
  float tau = (float)emphTcUs * 1.0e-6f;
  if (mode == EMPH_DE) {
    afDesignFirstOrder(f, 0.0f, 1.0f, tau, 1.0f);
    afScaleFirstOrder(f, 1.0f / afFirstOrderMag(f, 1000.0f));
  } else {
    float tauPole = 1.0f / (2.0f * PI * PREEMPH_POLE_HZ);
    afDesignFirstOrder(f, tau, 1.0f, tauPole, 1.0f);
    afScaleFirstOrder(f, 1.0f / afFirstOrderMag(f, 3000.0f));
  }
}

void afDesignAll() {
  afDesignEmph(rxEmph, audioInEmph);
  afDesignEmph(txEmph, audioOutEmph);
  AfFirstOrder probe;
  afDesignEmph(probe, EMPH_PRE);
  preemphGain1k = afFirstOrderMag(probe, 1000.0f);
  afDesignBiquad(rxHpf[0], RX_HPF_HZ, BW4_Q1, true);
  afDesignBiquad(rxHpf[1], RX_HPF_HZ, BW4_Q2, true);
  afDesignBiquad(txLpf[0], TX_LPF_HZ, BW4_Q1, false);
  afDesignBiquad(txLpf[1], TX_LPF_HZ, BW4_Q2, false);
  for (int i = 0; i < PLF_SECTIONS; i++) {   // v90: PL filter, fixed coefficients
    plf[i].b0 = PLF_COEF[i][0]; plf[i].b1 = PLF_COEF[i][1]; plf[i].b2 = PLF_COEF[i][2];
    plf[i].a1 = PLF_COEF[i][3]; plf[i].a2 = PLF_COEF[i][4];
    plf[i].z1 = plf[i].z2 = 0.0f;
    plfOut[i] = plf[i];                      // v100: same coefficients, zeroed state
  }
}

// 1 kHz gain in dB of an emphasis setting (0 for flat and de).
float emphGain1kDb(uint8_t mode) {
  return (mode == EMPH_PRE) ? 20.0f * log10f(preemphGain1k) : 0.0f;
}

const char* emphName(uint8_t mode) {
  switch (mode) {
    case EMPH_PRE: return "pre";
    case EMPH_DE:  return "de";
    default:       return "flat";
  }
}

int16_t afToInt16(float v) {
  v = (v >= 0.0f) ? v + 0.5f : v - 0.5f;
  if (v > 32767.0f) return 32767;
  if (v < -32768.0f) return -32768;
  return (int16_t)v;
}

// Input path, in place: mic/discriminator samples about to be encoded and sent.
// v89: DC blocker, always on: y = x - x[n-1] + R*y[n-1], R = 1 - 2*pi*10/16000
// (-3 dB at 10 Hz; 0.06 dB down at 67 Hz, nothing in the voice band). Backs up
// the codec's own high-pass, so no DC offset reaches the network even if a
// codec register is ever lost.
const float DC_BLOCK_R = 1.0f - 2.0f * PI * 10.0f / (float)SAMPLE_RATE;
float dcBlockX1 = 0.0f, dcBlockY1 = 0.0f;

void afProcessInput(int16_t* s, int n) {
  for (int i = 0; i < n; i++) {
    float x = (float)s[i];
    float y = x - dcBlockX1 + DC_BLOCK_R * dcBlockY1;
    dcBlockX1 = x;
    dcBlockY1 = y;
    x = y;
    if (rxHpfEnabled) {
      x = afBiquadRun(rxHpf[0], x);
      x = afBiquadRun(rxHpf[1], x);
    }
    if (plFilterEnabled) {   // v90: PL filter, ahead of the emphasis
      for (int k = 0; k < PLF_SECTIONS; k++) x = afBiquadRun(plf[k], x);
    }
    if (audioInEmph != EMPH_FLAT) x = afFirstOrderRun(rxEmph, x);
    s[i] = afToInt16(x);
  }
  for (int i = 0; i < 2; i++) { rxHpf[i].z1 = afFlush(rxHpf[i].z1); rxHpf[i].z2 = afFlush(rxHpf[i].z2); }
  for (int i = 0; i < PLF_SECTIONS; i++) { plf[i].z1 = afFlush(plf[i].z1); plf[i].z2 = afFlush(plf[i].z2); }
  rxEmph.z1 = afFlush(rxEmph.z1);
  dcBlockY1 = afFlush(dcBlockY1);
}

// Output path: src -> dst, samples about to go to the DAC.
void afProcessOutput(const int16_t* src, int16_t* dst, int n) {
  if (audioOutEmph == EMPH_FLAT && !txLpfEnabled && !plFilterOutEnabled) {
    memcpy(dst, src, n * sizeof(int16_t));
    return;
  }
  for (int i = 0; i < n; i++) {
    float x = (float)src[i];
    if (plFilterOutEnabled) {   // v100: PL filter on the output, first in the chain
      for (int k = 0; k < PLF_SECTIONS; k++) x = afBiquadRun(plfOut[k], x);
    }
    if (audioOutEmph != EMPH_FLAT) x = afFirstOrderRun(txEmph, x);
    if (txLpfEnabled) {
      x = afBiquadRun(txLpf[0], x);
      x = afBiquadRun(txLpf[1], x);
    }
    dst[i] = afToInt16(x);
  }
  txEmph.z1 = afFlush(txEmph.z1);
  for (int i = 0; i < 2; i++) { txLpf[i].z1 = afFlush(txLpf[i].z1); txLpf[i].z2 = afFlush(txLpf[i].z2); }
  for (int i = 0; i < PLF_SECTIONS; i++) { plfOut[i].z1 = afFlush(plfOut[i].z1); plfOut[i].z2 = afFlush(plfOut[i].z2); }   // v100
}

// v102: //get -- the settings roip-hub's Admin > Remote administration page shows and changes,
// one key=value per line, names stable. Read-only; nothing secret (no password, no key).
void printSettingsKV() {
  char v[64];
  Con.print(F("fw=")); Con.println(FW_VERSION_NUM);
  snprintf(v, sizeof(v), "%02X:%02X:%02X:%02X:%02X:%02X", macAddress[0], macAddress[1], macAddress[2], macAddress[3], macAddress[4], macAddress[5]);
  Con.print(F("mac=")); Con.println(v);
  Con.print(F("ip=")); Con.println(Ethernet.localIP().toString());
  Con.print(F("dhcp=")); Con.println(useDhcp ? F("on") : F("off"));
  Con.print(F("uptime_s=")); Con.println(millis() / 1000UL);
  Con.print(F("remote=")); Con.println(peerHost.length() ? peerHost : peerIP.toString());
  Con.print(F("dcn_address=")); Con.println(dcnSelfAddr);
  Con.print(F("encrypt=")); Con.println(secEncrypt ? F("on") : F("off"));
  Con.print(F("codec=")); Con.println(audioCodecMode == AUDIO_PKT_ADPCM ? F("adpcm") : audioCodecMode == AUDIO_PKT_ULAW ? F("ulaw") : audioCodecMode == AUDIO_PKT_OPUS ? F("opus") : F("pcm"));
  Con.print(F("opusbitrate=")); Con.println(opusBitrate);
  Con.print(F("opusframe=")); Con.println(opusFrameMs);
  Con.print(F("opusfec=")); Con.println(opusFec ? F("on") : F("off"));
  Con.print(F("adaptive=")); Con.println(adaptiveCodecEnabled ? F("on") : F("off"));
  Con.print(F("jitter=")); if (jbMode == 0) Con.println(F("auto")); else Con.println(jbMode);
  Con.print(F("levelin=")); Con.println(rxAudioLevel);
  Con.print(F("levelout=")); Con.println(txAudioLevel);
  Con.print(F("inputlevel=")); Con.println(micInputLevelDb);
  Con.print(F("audioin=")); Con.println(emphName(audioInEmph));
  Con.print(F("audioout=")); Con.println(emphName(audioOutEmph));
  Con.print(F("emphtc=")); Con.println(emphTcUs);
  Con.print(F("plfilter_in=")); Con.println(plFilterEnabled ? F("on") : F("off"));
  Con.print(F("plfilter_out=")); Con.println(plFilterOutEnabled ? F("on") : F("off"));
  Con.print(F("rxhpf=")); Con.println(rxHpfEnabled ? F("on") : F("off"));
  Con.print(F("txlpf=")); Con.println(txLpfEnabled ? F("on") : F("off"));
  Con.print(F("idlemute=")); Con.println(idleMuteEnabled ? F("on") : F("off"));
  Con.print(F("idlemute_ms=")); Con.println(idleMuteHangMs);
  Con.print(F("pttdelay=")); Con.println(corOutputTailHangMs);
  Con.print(F("audiotimeout=")); Con.println(remoteAudioTimeoutMs);
}

void printFilterStatus() {
  Con.println(F("--- Audio filters ---"));
  Con.print(F("  Input  (audio in -> network):   emphasis "));
  Con.print(emphName(audioInEmph));
  Con.print(F(",  300 Hz high-pass "));
  Con.print(rxHpfEnabled ? F("ON") : F("off"));
  Con.print(F(",  PL filter "));
  Con.println(plFilterEnabled ? F("ON (removes tones below 230 Hz)") : F("off"));
  Con.print(F("  Output (network -> audio out):  emphasis "));
  Con.print(emphName(audioOutEmph));
  Con.print(F(",  3 kHz low-pass "));
  Con.print(txLpfEnabled ? F("ON") : F("off"));
  Con.print(F(",  PL filter "));   // v100
  Con.println(plFilterOutEnabled ? F("ON (removes tones below 230 Hz)") : F("off"));
  Con.print(F("  Idle mute (DAC muted with nothing to play): "));   // v98
  if (idleMuteEnabled) {
    Con.print(F("ON, after "));
    Con.print(idleMuteHangMs);
    Con.print(F(" ms -- now "));
    Con.print(dacMuted ? F("muted") : F("playing"));
    Con.print(F(", muted "));
    Con.print((unsigned long)idleMuteCount);
    Con.println(F(" times since boot"));
  } else Con.println(F("off"));
  Con.print(F("  Time constant: "));
  Con.print(emphTcUs);
  Con.println(emphTcUs == EMPH_TC_US_DEFAULT ? F(" us (land-mobile / amateur FM standard)") : F(" us"));
  if (audioInEmph == EMPH_PRE || audioOutEmph == EMPH_PRE) {
    Con.print(F("  Pre-emphasis is unity at 3 kHz, so 1 kHz is "));
    Con.print(20.0f * log10f(preemphGain1k), 1);
    Con.print(F(" dB on the "));
    if (audioInEmph == EMPH_PRE && audioOutEmph == EMPH_PRE) Con.print(F("input and output"));
    else Con.print(audioInEmph == EMPH_PRE ? F("input") : F("output"));
    Con.println(F(" -- raise //levelin or //levelout to suit (~0.64 dB per step above 50)."));
  }
  if (audioInEmph == EMPH_DE && !rxHpfEnabled && !plFilterEnabled) {
    Con.println(F("  Note: input de-emphasis boosts CTCSS ~13 dB relative to 1 kHz -- //plfilter,on is recommended."));
  }
}

void setupI2S() {
  // Full-duplex I2S: TX and RX run on shared BCLK/WS but separate
  // DIN/DOUT lines, which is exactly what the schematic gives you
  // (CODEC_DSDIN and CODEC_ASDOUT are independent pins).
  i2s_config_t i2sConfig = {
    .mode = (i2s_mode_t)(I2S_MODE_MASTER | I2S_MODE_TX | I2S_MODE_RX),
    .sample_rate = SAMPLE_RATE,
    .bits_per_sample = I2S_BITS_PER_SAMPLE_16BIT,
    .channel_format = I2S_CHANNEL_FMT_RIGHT_LEFT,
    .communication_format = I2S_COMM_FORMAT_STAND_I2S,
    .intr_alloc_flags = ESP_INTR_FLAG_LEVEL1,
    .dma_buf_count = 12, // bumped from 6 during signal-generator bring-up testing (test 05) for
                          // extra TX headroom; didn't end up being the fix for the audio spike
                          // found there (that traced to SCLK feedthrough into the analog output,
                          // a board-layout issue -- see note near setupCodec()), but it's a
                          // cheap, harmless margin increase worth keeping
    .dma_buf_len = 256,
    .use_apll = true,
    .tx_desc_auto_clear = true
  };

  i2s_pin_config_t pinConfig = {
    .mck_io_num = PIN_I2S_MCLK,
    .bck_io_num = PIN_I2S_BCLK,
    .ws_io_num = PIN_I2S_WS,
    .data_out_num = PIN_I2S_DOUT,
    .data_in_num = PIN_I2S_DIN
  };

  i2s_driver_install(I2S_NUM_0, &i2sConfig, 0, NULL);
  i2s_set_pin(I2S_NUM_0, &pinConfig);
}

// ============================================================================
// LINK STATE SERVICE — see signal model note in the file header
// ============================================================================

void serviceRadioState() {
  pttInputActiveLast = pttInputActive;
  pttInputActive = readPttInputDebounced();

  if (diagVerbose && pttInputActive != pttInputActiveLast) {
    Log.print(F("PTT_INPUT transition @"));
    Log.print(millis());
    Log.println(pttInputActive ? F("ms: -> ACTIVE") : F("ms: -> idle"));
  }

  // Local -> network path: runs whenever PTT_INPUT is being pulled low
  // externally, independent of the remote-audio path below.
  if (pttInputActive) {
    if (!pttInputActiveLast) {
      adpcmResetEncoder(); // fresh key-up — don't carry ADPCM state across the silence gap
      afResetInput();      // v76: same for the input filters
      flushMicCaptureBacklog(); // start from live audio, not ~190ms of stale pre-key-up DMA backlog
    }
    // Real audio always wins — cancel any tone or unkey sequence in
    // progress rather than talking over it.
    toneActive = false;
    unkeyPhase = UNKEY_PHASE_NONE;
    streamMicToNetwork();
  } else {
    // Falling edge (was active, just went inactive): kick off the unkey
    // sequence if one's configured (tone duration 0 = disabled).
    if (pttInputActiveLast && unkeyToneDurationMs > 0) {
      unkeyPhase = UNKEY_PHASE_PRE_DELAY;
      unkeyPhaseStartMs = millis();
    }

    if (unkeyPhase != UNKEY_PHASE_NONE) {
      serviceUnkeySequence();
    } else if (toneActive) {
      // Manual //tone in progress
      if (millis() - toneStartMs < toneDurationMs) {
        streamGeneratedTone();
      } else {
        toneActive = false;
      }
    } else {
      // No audio data goes out at all — just a minimal periodic keepalive
      // so the peer can tell "link idle" from "link dead."
      serviceAudioKeepalive();
    }
  }

  // Remote -> COR_OUTPUT path: runs whenever remote audio is recent,
  // independent of local PTT_INPUT state. Both paths can be active at
  // the same time — see the full-duplex note in the file header.
  bool remoteAudioRecent = (millis() - lastRemotePacketMs) < remoteAudioTimeoutMs;
  if (remoteAudioRecent) {
    assertCorOutput();
  } else {
    serviceCorOutputTailHang();
  }
}

bool readPttInput() {
  // Active LOW: external device pulls this to ground via J3 pin4 -> U3
  // (I2->O2 feeding I3->O3) -> U2 pin9. Idles HIGH via R31's pull-up.
  return digitalRead(PIN_PTT_INPUT) == LOW;
}

// PTT_INPUT debounce -- the raw read above has no filtering at all. A
// bench jumper/switch bounce, or a glitch as brief as a single loop()
// pass, was enough to read as a fall-then-rise: that immediately (a)
// stops streamMicToNetwork() for that instant and (b) fires the
// falling-edge unkey-sequence trigger in serviceRadioState() -- both of
// which chop real audio into short bursts with gaps, which is exactly
// what was showing up on the scope even after the I2S/jitter-buffer
// fixes in v12/v13 (this is upstream of all of that; those fixes had
// nothing to act on here). Same debounce treatment already used for this
// same signal class in the standalone GPIO bring-up test
// (06_gpio_pin_test.ino) -- the main firmware just never got it applied
// to PTT_INPUT specifically.
const unsigned long PTT_DEBOUNCE_MS = 20;
bool pttInputRawLast = false;
unsigned long pttInputLastChangeMs = 0;
bool pttInputDebouncedState = false;

bool readPttInputDebounced() {
  bool raw = readPttInput();
  if (raw != pttInputRawLast) {
    pttInputRawLast = raw;
    pttInputLastChangeMs = millis();
  }
  if ((millis() - pttInputLastChangeMs) >= PTT_DEBOUNCE_MS) {
    pttInputDebouncedState = raw;
  }
  return pttInputDebouncedState;
}

void assertCorOutput() {
  if (!corOutputActive) {
    digitalWrite(PIN_COR_OUTPUT, HIGH);   // U3 (I1->O1) inverts this to an active-low signal at J3 pin2
    corOutputActive = true;
    Log.print(F("COR_OUTPUT: asserted (remote audio arriving) @"));
    Log.print(millis());
    Log.println(F("ms"));
  }
  corOutputTailHangStart = millis();
}

void deassertCorOutput() {
  digitalWrite(PIN_COR_OUTPUT, LOW);
  corOutputActive = false;
  Log.print(F("COR_OUTPUT: released @"));
  Log.print(millis());
  Log.println(F("ms"));
}

void serviceCorOutputTailHang() {
  if (corOutputActive && (millis() - corOutputTailHangStart > corOutputTailHangMs)) {
    deassertCorOutput();
  }
}

// ============================================================================
// IMA ADPCM — standard, published algorithm (the same one used ubiquitously
// in .wav ADPCM, embedded audio codecs, etc.) — not a guess, a well-known
// spec. 4:1 compression: 2 samples packed per byte as two 4-bit nibbles.
// Encoder and decoder each keep their own persistent predictor/index state
// across calls, reset at the start of each new keyed transmission so state
// doesn't drift across silence gaps between transmissions.
// ============================================================================

static const int8_t IMA_INDEX_TABLE[16] = {
  -1, -1, -1, -1, 2, 4, 6, 8,
  -1, -1, -1, -1, 2, 4, 6, 8
};
static const int16_t IMA_STEP_TABLE[89] = {
  7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31,
  34, 37, 41, 45, 50, 55, 60, 66, 73, 80, 88, 97, 107, 118, 130, 143,
  157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449, 494, 544, 598, 658,
  724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272, 2499, 2749, 3024,
  3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899,
  15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767
};

int32_t adpcmEncPredictor = 0; int8_t adpcmEncIndex = 0;
int32_t adpcmDecPredictor = 0; int8_t adpcmDecIndex = 0;

void adpcmResetEncoder() { adpcmEncPredictor = 0; adpcmEncIndex = 0; }
void adpcmResetDecoder() { adpcmDecPredictor = 0; adpcmDecIndex = 0; }

uint8_t adpcmEncodeSample(int16_t sample) {
  int32_t diff = sample - adpcmEncPredictor;
  uint8_t sign = (diff < 0) ? 8 : 0;
  if (sign) diff = -diff;

  int32_t step = IMA_STEP_TABLE[adpcmEncIndex];
  int32_t diffq = step >> 3;
  uint8_t code = 0;
  if (diff >= step) { code |= 4; diff -= step; diffq += step; }
  step >>= 1;
  if (diff >= step) { code |= 2; diff -= step; diffq += step; }
  step >>= 1;
  if (diff >= step) { code |= 1; diffq += step; }

  if (sign) adpcmEncPredictor -= diffq; else adpcmEncPredictor += diffq;
  if (adpcmEncPredictor > 32767) adpcmEncPredictor = 32767;
  if (adpcmEncPredictor < -32768) adpcmEncPredictor = -32768;

  adpcmEncIndex += IMA_INDEX_TABLE[code | sign];
  if (adpcmEncIndex < 0) adpcmEncIndex = 0;
  if (adpcmEncIndex > 88) adpcmEncIndex = 88;

  return code | sign;
}

int16_t adpcmDecodeSample(uint8_t code) {
  int32_t step = IMA_STEP_TABLE[adpcmDecIndex];
  int32_t diffq = step >> 3;
  if (code & 4) diffq += step;
  if (code & 2) diffq += step >> 1;
  if (code & 1) diffq += step >> 2;

  if (code & 8) adpcmDecPredictor -= diffq; else adpcmDecPredictor += diffq;
  if (adpcmDecPredictor > 32767) adpcmDecPredictor = 32767;
  if (adpcmDecPredictor < -32768) adpcmDecPredictor = -32768;

  adpcmDecIndex += IMA_INDEX_TABLE[code];
  if (adpcmDecIndex < 0) adpcmDecIndex = 0;
  if (adpcmDecIndex > 88) adpcmDecIndex = 88;

  return (int16_t)adpcmDecPredictor;
}

// v68 packet format: every ADPCM payload starts with the encoder's state
// as it stood BEFORE this block -- predictor (int16, little-endian) and
// step index (uint8) -- followed by the SAMPLES_PER_PACKET/2 data bytes.
// This is the standard IMA ADPCM block-header approach (as in .wav files).
//
// Why: v67 and earlier sent data bytes only, so the decoder had to track
// the encoder's state from the start of the stream. The encoder resets at
// every PTT key-up, but the decoder only reset at the first stream after
// boot -- so from the second transmission on, the decoder started with a
// leftover (larger) step index and every decoded change came out bigger:
// audibly louder ADPCM audio for the whole transmission (bench-confirmed).
// A lost packet desynchronized the two the same way. With the state in
// every packet, each packet decodes correctly on its own.
const int ADPCM_HEADER_BYTES = 3;
const int ADPCM_PAYLOAD_BYTES = ADPCM_HEADER_BYTES + SAMPLES_PER_PACKET / 2;

// out must hold ADPCM_PAYLOAD_BYTES; samples = SAMPLES_PER_PACKET int16s
void adpcmEncodeBlock(const int16_t* samples, uint8_t* out) {
  int16_t pred = (int16_t)adpcmEncPredictor;
  out[0] = (uint8_t)(pred & 0xFF);
  out[1] = (uint8_t)((pred >> 8) & 0xFF);
  out[2] = (uint8_t)adpcmEncIndex;
  uint8_t* data = out + ADPCM_HEADER_BYTES;
  for (int i = 0; i < SAMPLES_PER_PACKET; i += 2) {
    uint8_t lo = adpcmEncodeSample(samples[i]);
    uint8_t hi = adpcmEncodeSample(samples[i + 1]);
    data[i / 2] = lo | (hi << 4);
  }
}

// len = received payload length. A v68 packet (ADPCM_PAYLOAD_BYTES) loads
// the sender's state first. A v67-style packet (data only) still decodes
// with the running state, so a mixed pair keeps working as well as it did.
void adpcmDecodeBlock(const uint8_t* in, int len, int16_t* samples) {
  const uint8_t* data = in;
  if (len >= ADPCM_PAYLOAD_BYTES) {
    adpcmDecPredictor = (int16_t)((uint16_t)in[0] | ((uint16_t)in[1] << 8));
    int8_t idx = (int8_t)in[2];
    if (idx < 0) idx = 0;
    if (idx > 88) idx = 88;
    adpcmDecIndex = idx;
    data = in + ADPCM_HEADER_BYTES;
  } else if (len < SAMPLES_PER_PACKET / 2) {
    for (int i = 0; i < SAMPLES_PER_PACKET; i++) samples[i] = 0; // runt packet -- play silence
    return;
  }
  for (int i = 0; i < SAMPLES_PER_PACKET; i += 2) {
    samples[i]     = adpcmDecodeSample(data[i / 2] & 0x0F);
    samples[i + 1] = adpcmDecodeSample((data[i / 2] >> 4) & 0x0F);
  }
}

// ============================================================================
// G.711 mu-law — ITU-T standard, stateless, formula-based. 2:1 compression:
// one byte per sample. Simpler and lower-latency than ADPCM, at a smaller
// bandwidth win — a reasonable middle ground between PCM and ADPCM.
// ============================================================================

uint8_t ulawEncodeSample(int16_t sample) {
  const int16_t MULAW_BIAS = 0x84, MULAW_CLIP = 32635;
  int16_t sign = (sample < 0) ? 0x80 : 0;
  if (sample < 0) sample = -sample;
  if (sample > MULAW_CLIP) sample = MULAW_CLIP;
  sample += MULAW_BIAS;

  int16_t exponent = 7;
  for (int16_t mask = 0x4000; (sample & mask) == 0 && exponent > 0; mask >>= 1) exponent--;
  int16_t mantissa = (sample >> (exponent + 3)) & 0x0F;
  return (uint8_t)(~(sign | (exponent << 4) | mantissa));
}

int16_t ulawDecodeSample(uint8_t ulaw) {
  const int16_t MULAW_BIAS = 0x84;
  ulaw = ~ulaw;
  int16_t sign = ulaw & 0x80;
  int16_t exponent = (ulaw >> 4) & 0x07;
  int16_t mantissa = ulaw & 0x0F;
  int16_t sample = ((mantissa << 3) + MULAW_BIAS) << exponent;
  sample -= MULAW_BIAS;
  return sign ? -sample : sample;
}

void ulawEncodeBlock(const int16_t* samples, uint8_t* out) {
  for (int i = 0; i < SAMPLES_PER_PACKET; i++) out[i] = ulawEncodeSample(samples[i]);
}
void ulawDecodeBlock(const uint8_t* in, int16_t* samples) {
  for (int i = 0; i < SAMPLES_PER_PACKET; i++) samples[i] = ulawDecodeSample(in[i]);
}

// ============================================================================
// OPUS — SCAFFOLD, NOT VERIFIED. See the OPUS INTEGRATION note near
// AUDIO_PKT_OPUS's definition for what "verified" vs "not verified"
// means here specifically. Calls below are written against the real
// libopus C API (opus_encoder_create / opus_encode / opus_decoder_create
// / opus_decode) and confirmed against a real working example sketch
// using sh123/esp32_opus_arduino — the call signatures line up.
//
// STACK SIZE — genuinely important, not a minor tuning note: Opus
// leans heavily on alloca() internally and wants roughly 30KB of stack
// available to the task that calls encode/decode. The reference example
// this was checked against runs Opus in its own dedicated FreeRTOS task
// (xTaskCreate with a 32000-byte stack) for exactly this reason — NOT
// from the Arduino main loop(), which has a much smaller default stack.
// As scaffolded below, opusEncodeBlock()/opusDecodeBlock() are called
// directly from sendAudioFrame()/serviceIncomingAudio() in the main
// loop() — that's very likely a real stack-overflow risk on actual
// hardware, not just a style concern, and should be restructured into a
// dedicated task (audio in/out via a queue to/from loop()) before this
// is trusted, not just before it's optimized.
//
// #define ROIP_HAVE_OPUS at the top of the sketch once a real Opus
// library is added to the Arduino project, then build and bench-test on
// real hardware before trusting any of this. Until then, this stays
// compiled out, and selecting Opus falls back to PCM (see the console
// command handler) rather than silently sending garbage.
// ============================================================================
#ifdef ROIP_HAVE_OPUS
#include <opus.h>

// ============================================================================
// DEDICATED OPUS TASK — Opus needs ~30KB of stack internally (uses
// alloca() heavily), far more than the main loop() task has. This runs
// all real Opus calls on their own FreeRTOS task with a proper stack,
// and exposes opusEncodeBlock()/opusDecodeBlock() as synchronous
// wrappers — same names, same call signatures as before — so
// sendAudioFrame()/serviceIncomingAudio() don't need to change at all.
// Each call blocks the caller until the Opus task finishes and hands
// the result back through a queue, so behavior from the main loop's
// perspective is unchanged; only where the actual stack-hungry work
// happens is different.
// ============================================================================

OpusEncoder* opusEncoderReal = nullptr;
OpusDecoder* opusDecoderReal = nullptr;
QueueHandle_t opusRequestQueue = nullptr;
QueueHandle_t opusResponseQueue = nullptr;
TaskHandle_t opusTaskHandle = nullptr;

// Runs ONLY on the dedicated Opus task — never called directly from
// loop() or setup(), so encoder/decoder creation itself also happens on
// the task with adequate stack, not just the encode/decode calls.
void setupOpusReal() {
  int err;
  opusEncoderReal = opus_encoder_create(SAMPLE_RATE, 1, OPUS_APPLICATION_VOIP, &err);
  if (err != OPUS_OK || opusEncoderReal == nullptr) {
    Log.println(F("Opus encoder init failed"));
  } else {
    opus_encoder_ctl(opusEncoderReal, OPUS_SET_BITRATE(opusBitrate));
    // Complexity 1, not a higher guess — a real ESP32-S3 benchmark found
    // 16kHz encoding at complexity 1 already costs ~70% of one core.
    // Retune upward only after measuring actual headroom on hardware.
    opus_encoder_ctl(opusEncoderReal, OPUS_SET_COMPLEXITY(1));
    opus_encoder_ctl(opusEncoderReal, OPUS_SET_SIGNAL(OPUS_SIGNAL_VOICE));
    opus_encoder_ctl(opusEncoderReal, OPUS_SET_INBAND_FEC(opusFec ? 1 : 0));        // v85
    opus_encoder_ctl(opusEncoderReal, OPUS_SET_PACKET_LOSS_PERC(opusFec ? 10 : 0));
  }

  opusDecoderReal = opus_decoder_create(SAMPLE_RATE, 1, &err);
  if (err != OPUS_OK || opusDecoderReal == nullptr) {
    Log.println(F("Opus decoder init failed"));
  }
}

void opusTaskFunc(void* param) {
  setupOpusReal();
  OpusRequest req;
  OpusResponse resp;
  for (;;) {
    if (xQueueReceive(opusRequestQueue, &req, portMAX_DELAY) == pdTRUE) {
      memset(&resp, 0, sizeof(resp));
      if (req.op == OPUS_OP_ENCODE) {
        if (opusEncoderReal != nullptr) {
          int n = opus_encode(opusEncoderReal, req.samples, req.frameSamples, resp.encodedOut, MAX_OPUS_PACKET_BYTES);
          resp.encodedOutLen = (n > 0) ? n : 0;
        }
      } else { // OPUS_OP_DECODE
        if (opusDecoderReal != nullptr) {
          const uint8_t* inPtr = (req.encodedInLen > 0) ? req.encodedIn : nullptr;
          int n = opus_decode(opusDecoderReal, inPtr, req.encodedInLen, resp.samplesOut, req.frameSamples, req.decodeFec ? 1 : 0);
          resp.decodedSamples = (n > 0) ? n : 0;
        }
      }
      xQueueSend(opusResponseQueue, &resp, portMAX_DELAY);
    }
  }
}

void setupOpus() {
  opusRequestQueue = xQueueCreate(1, sizeof(OpusRequest));
  opusResponseQueue = xQueueCreate(1, sizeof(OpusResponse));
  if (opusRequestQueue == nullptr || opusResponseQueue == nullptr) {
    Log.println(F("Opus task queue creation failed — Opus unavailable this boot"));
    return;
  }
  // 32000-byte stack matches what the reference example this was
  // checked against actually uses, for the same reason. Pinned to core
  // 1 (same as LoopCore in this build's FQBN) — adjust if that changes.
  xTaskCreatePinnedToCore(opusTaskFunc, "opus_task", 32000, nullptr, 5, &opusTaskHandle, 1);
}

// v85: nSamples = 160 (10 ms) or 320 (20 ms). The request/response buffers
// are static -- each is about 1 kB and only loop() calls these, so they
// stay off loop()'s 8 kB stack.
static OpusRequest opusReqBuf;
static OpusResponse opusRespBuf;

int opusEncodeBlock(const int16_t* samples, int nSamples, uint8_t* out, int maxBytes) {
  if (opusRequestQueue == nullptr || opusResponseQueue == nullptr) return 0;
  OpusRequest &req = opusReqBuf;
  req.op = OPUS_OP_ENCODE;
  memcpy(req.samples, samples, nSamples * sizeof(int16_t));
  req.frameSamples = nSamples;
  req.decodeFec = false;
  req.encodedInLen = 0;
  xQueueSend(opusRequestQueue, &req, portMAX_DELAY);
  OpusResponse &resp = opusRespBuf;
  xQueueReceive(opusResponseQueue, &resp, portMAX_DELAY);
  int n = resp.encodedOutLen;
  if (n > maxBytes) n = 0; // shouldn't happen given MAX_OPUS_PACKET_BYTES's margin, but stay defensive
  if (n > 0) memcpy(out, resp.encodedOut, n);
  return n;
}

// v85: decodes into samples (room for maxSamples) and returns how many came
// out -- 160 or 320, whatever the packet holds. fec = recover the packet
// BEFORE this one from this one's FEC data; maxSamples must then be exactly
// the lost packet's length. Returns 0 on failure.
int opusDecodeBlock(const uint8_t* in, int len, int16_t* samples, int maxSamples, bool fec) {
  if (opusRequestQueue == nullptr || opusResponseQueue == nullptr) {
    memset(samples, 0, maxSamples * sizeof(int16_t));
    return 0;
  }
  OpusRequest &req = opusReqBuf;
  req.op = OPUS_OP_DECODE;
  req.frameSamples = maxSamples;
  req.decodeFec = fec;
  // in == nullptr / len == 0 tells Opus this frame was lost — its own
  // packet loss concealment synthesizes a plausible continuation rather
  // than silence, a real advantage over PCM/ADPCM/u-law on a lossy link.
  req.encodedInLen = (in != nullptr && len > 0) ? len : 0;
  if (req.encodedInLen > 0) {
    if (req.encodedInLen > MAX_OPUS_PACKET_BYTES) req.encodedInLen = MAX_OPUS_PACKET_BYTES; // defensive clamp
    memcpy(req.encodedIn, in, req.encodedInLen);
  }
  xQueueSend(opusRequestQueue, &req, portMAX_DELAY);
  OpusResponse &resp = opusRespBuf;
  xQueueReceive(opusResponseQueue, &resp, portMAX_DELAY);
  int n = resp.decodedSamples;
  if (n > maxSamples) n = maxSamples;
  memcpy(samples, resp.samplesOut, (n > 0 ? n : 0) * sizeof(int16_t));
  return n;
}

void applyOpusBitrate() {
  // Runs on whichever task calls it (console command handler, main
  // loop) — opus_encoder_ctl itself is just a struct field write, cheap
  // and not stack-hungry like encode/decode, so no need to route this
  // through the queue too.
  if (opusEncoderReal != nullptr) opus_encoder_ctl(opusEncoderReal, OPUS_SET_BITRATE(opusBitrate));
}

// v85: FEC on or off (same reasoning as applyOpusBitrate: a field write, safe
// from loop() because the encode call is synchronous).
void applyOpusFec() {
  if (opusEncoderReal == nullptr) return;
  opus_encoder_ctl(opusEncoderReal, OPUS_SET_INBAND_FEC(opusFec ? 1 : 0));
  opus_encoder_ctl(opusEncoderReal, OPUS_SET_PACKET_LOSS_PERC(opusFec ? 10 : 0));
}
#else
int opusEncodeBlock(const int16_t* samples, int nSamples, uint8_t* out, int maxBytes) { return 0; }
int opusDecodeBlock(const uint8_t* in, int len, int16_t* samples, int maxSamples, bool fec) { memset(samples, 0, maxSamples * sizeof(int16_t)); return 0; }
void applyOpusBitrate() {}
void applyOpusFec() {}
void setupOpus() {}
#endif

// ============================================================================
// AUDIO STREAMING — see packet format and jitter buffer notes above.
// ============================================================================

// Encodes txAudioBuf (SAMPLES_PER_PACKET int16 samples) per audioCodecMode,
// packs [type][seq][payload], sends it, and advances the shared sequence
// counter. Every real-audio-bearing send (mic, tone, unkey-sequence
// silence) routes through this one function, so the receiver's jitter
// buffer sees one continuous, correctly-ordered stream regardless of
// which of those three produced any given frame.
uint8_t audioPktBuf[6 + SAMPLES_PER_PACKET * sizeof(int16_t)]; // sized for worst case (PCM)

// v85: 20 ms Opus. The first 10 ms frame of each pair waits here (with its
// sequence number); the second completes the packet. A half left waiting
// (end of a transmission) is sent padded with 10 ms of silence by
// opusFlushPending(), so sequence numbers stay continuous.
int16_t opusPend[SAMPLES_PER_PACKET];
bool opusPendValid = false;
uint32_t opusPendSeq = 0;
unsigned long opusPendMs = 0;
const unsigned long OPUS_PEND_MAX_MS = 25;

bool opus20Active() {
  return opusFrameMs == 20 && isLinkAlive() && peerFwVersion >= 85;
}

// Encodes n samples (160 or 320) as one Opus packet with sequence seq and sends it.
void sendOpusPacket(const int16_t* samples, int n, uint32_t seq) {
  audioPktBuf[0] = AUDIO_PKT_OPUS;
  audioPktBuf[1] = (seq >> 24) & 0xFF;
  audioPktBuf[2] = (seq >> 16) & 0xFF;
  audioPktBuf[3] = (seq >> 8) & 0xFF;
  audioPktBuf[4] = seq & 0xFF;
  int len = opusEncodeBlock(samples, n, audioPktBuf + 5, sizeof(audioPktBuf) - 5);
  if (len <= 0) return;
  udpSendToPeer(audioUdp, audioUdpPort, audioPktBuf, 5 + len);
}

void opusFlushPending() {
  if (!opusPendValid) return;
  static int16_t pair[OPUS_MAX_SAMPLES];
  memcpy(pair, opusPend, sizeof(opusPend));
  memset(pair + SAMPLES_PER_PACKET, 0, SAMPLES_PER_PACKET * sizeof(int16_t));
  opusPendValid = false;
  sendOpusPacket(pair, OPUS_MAX_SAMPLES, opusPendSeq);
  txSeqNum++; // the padding frame's number
}

void serviceOpusPending() {
  if (opusPendValid && millis() - opusPendMs > OPUS_PEND_MAX_MS) opusFlushPending();
}

void sendAudioFrame(int16_t* samples) {
  if (peerIP == IPAddress(0, 0, 0, 0)) return;
  if (!ethernetLinkOk()) return;

  if (audioCodecMode == AUDIO_PKT_OPUS && opus20Active()) {
    if (!opusPendValid) {               // first half: hold it
      memcpy(opusPend, samples, sizeof(opusPend));
      opusPendSeq = txSeqNum;
      opusPendValid = true;
      opusPendMs = millis();
      txSeqNum++;
      return;
    }
    static int16_t pair[OPUS_MAX_SAMPLES]; // second half: send the pair
    memcpy(pair, opusPend, sizeof(opusPend));
    memcpy(pair + SAMPLES_PER_PACKET, samples, SAMPLES_PER_PACKET * sizeof(int16_t));
    opusPendValid = false;
    sendOpusPacket(pair, OPUS_MAX_SAMPLES, opusPendSeq);
    txSeqNum++;
    return;
  }
  opusFlushPending(); // codec or frame length just changed with a half waiting

  uint8_t type = audioCodecMode;
  int payloadLen;
  audioPktBuf[0] = type;
  audioPktBuf[1] = (txSeqNum >> 24) & 0xFF;
  audioPktBuf[2] = (txSeqNum >> 16) & 0xFF;
  audioPktBuf[3] = (txSeqNum >> 8) & 0xFF;
  audioPktBuf[4] = txSeqNum & 0xFF;

  if (type == AUDIO_PKT_ADPCM) {
    adpcmEncodeBlock(samples, audioPktBuf + 5);
    payloadLen = ADPCM_PAYLOAD_BYTES;
  } else if (type == AUDIO_PKT_ULAW) {
    ulawEncodeBlock(samples, audioPktBuf + 5);
    payloadLen = SAMPLES_PER_PACKET;
  } else if (type == AUDIO_PKT_OPUS) {
    int n = opusEncodeBlock(samples, SAMPLES_PER_PACKET, audioPktBuf + 5, sizeof(audioPktBuf) - 5);
    if (n <= 0) return; // encoder not available/not built (see OPUS INTEGRATION note) — drop rather than send garbage
    payloadLen = n;
  } else {
    memcpy(audioPktBuf + 5, samples, SAMPLES_PER_PACKET * sizeof(int16_t));
    payloadLen = SAMPLES_PER_PACKET * sizeof(int16_t);
  }

  // TEMPORARY DIAGNOSTIC (v56): TX-side equivalent of the dcnClient.write()
  // timing added earlier for the DCN direction -- this board's own
  // outbound DCN/GPIO traffic could plausibly stall THIS send the same
  // way it was shown to disrupt incoming audio reception on the other
  // board.
  unsigned long audioSendT0 = millis();
  udpSendToPeer(audioUdp, audioUdpPort, audioPktBuf, 5 + payloadLen);
  unsigned long audioSendDt = millis() - audioSendT0;
  if (instrumentationEnabled && audioSendDt > 15) {
    Log.print(F("[DIAG] audioUdp send took "));
    Log.print(audioSendDt);
    Log.print(F("ms @"));
    Log.println(millis());
  }
  txSeqNum++;
}

void sendControlPacket(uint8_t type) {
  udpSendToPeer(audioUdp, audioUdpPort, &type, 1);
}

uint32_t captureFramesSent = 0;
unsigned long lastCaptureStatsMs = 0;
const unsigned long CAPTURE_STATS_INTERVAL_MS = 1000;
const int MAX_CAPTURE_FRAMES_PER_PASS = 4; // catch-up bound after a loop() stall

int16_t rxStereoCapture[SAMPLES_PER_PACKET * 2]; // I2S is 2-channel (RIGHT_LEFT): 320 int16s = 10ms
size_t rxCaptureFill = 0; // bytes accumulated toward the current frame

// Discards whatever has piled up in the I2S RX DMA while PTT was idle
// (up to ~190ms with 12 x 256-frame DMA buffers), so a new transmission
// starts with live audio instead of stale pre-key-up audio plus that
// much added latency for the whole transmission.
void flushMicCaptureBacklog() {
  size_t n;
  int guard = 0;
  do {
    n = 0;
    i2s_read(I2S_NUM_0, rxStereoCapture, sizeof(rxStereoCapture), &n, 0);
  } while (n > 0 && ++guard < 64);
  rxCaptureFill = 0;
}

// v63: capture is now paced by the I2S DMA itself rather than a millis()
// 10ms gate. The old gate ("lastCaptureMs = now") ran slower than real
// time, could never make up a loop() stall, and threw away any partial
// read as a "MISS" -- so after a stall (e.g. a DCN-triggered display
// redraw) the sender's stream fell permanently behind real time while
// sequence numbers stayed contiguous, which is what pushed the receiver
// into the stuck "every packet too late" state. Now: read whatever's
// available without blocking, keep partial data, and send every full
// 10ms frame that has accumulated (up to a few per pass to catch up).
void streamMicToNetwork() {
  for (int f = 0; f < MAX_CAPTURE_FRAMES_PER_PASS; f++) {
    size_t n = 0;
    i2s_read(I2S_NUM_0, ((uint8_t*)rxStereoCapture) + rxCaptureFill,
             sizeof(rxStereoCapture) - rxCaptureFill, &n, 0);
    rxCaptureFill += n;
    if (rxCaptureFill < sizeof(rxStereoCapture)) break; // not a full frame yet -- finish it next pass
    rxCaptureFill = 0;

    for (int i = 0; i < SAMPLES_PER_PACKET; i++) {
      txAudioBuf[i] = rxStereoCapture[i * 2]; // left channel only -- MIC1P is the only physical input
    }
    memcpy(scopeInSamples, txAudioBuf, sizeof(scopeInSamples)); // for PAGE_SCOPE_IN (raw input)
    lvlMeasure(txAudioBuf, SAMPLES_PER_PACKET, true); // v83: level meter, before the filters
    afProcessInput(txAudioBuf, SAMPLES_PER_PACKET); // v76: high-pass / de-emphasis, if on
    sendAudioFrame(txAudioBuf);
    captureFramesSent++;
  }

  // Once-per-second frame count, gated behind //diag,on -- should read
  // ~100 frames/s while PTT is held.
  unsigned long now = millis();
  if (now - lastCaptureStatsMs >= CAPTURE_STATS_INTERVAL_MS) {
    lastCaptureStatsMs = now;
    if (diagVerbose) {
      Log.print(F("Capture stats @"));
      Log.print(now);
      Log.print(F("ms: "));
      Log.print(captureFramesSent);
      Log.println(F(" frames sent in last ~1s (target ~100)"));
    }
    captureFramesSent = 0;
  }
}

// Lightweight, independent mic capture purely for PAGE_SCOPE_IN — lets
// you monitor the mic signal on the display without needing to hold PTT
// (streamMicToNetwork() above already keeps scopeInSamples fresh whenever
// PTT IS held, so this only needs to run the rest of the time). Gated to
// only run while that page is actually showing, to avoid a second I2S
// read contending with playout when nobody's looking at it. Doesn't
// touch txAudioBuf, sendAudioFrame(), or txSeqNum -- display-only, never
// transmitted.
unsigned long lastScopeCaptureMs = 0;
int16_t scopeStereoCapture[OPUS_TASK_FRAME_SAMPLES * 2];

void serviceScopeCapture() {
  // v83: also feeds the level meter (LEVELS page, //levels,on).
  bool wanted = (displayPage == PAGE_SCOPE_IN || displayPage == PAGE_LEVELS || levelsLive);
  if (!wanted || pttInputActive) return;

  unsigned long now = millis();
  if (now - lastScopeCaptureMs < FRAME_DURATION_MS) return;
  lastScopeCaptureMs = now;

  size_t bytesRead = 0;
  esp_err_t err = i2s_read(I2S_NUM_0, scopeStereoCapture, sizeof(scopeStereoCapture), &bytesRead, pdMS_TO_TICKS(5));
  if (err == ESP_OK && bytesRead >= sizeof(scopeStereoCapture)) {
    for (int i = 0; i < OPUS_TASK_FRAME_SAMPLES; i++) {
      scopeInSamples[i] = scopeStereoCapture[i * 2]; // left channel only, same as streamMicToNetwork()
    }
    lvlMeasure(scopeInSamples, OPUS_TASK_FRAME_SAMPLES, true); // v83
  }
}

// v83: level meter -- see the globals near brVolBytes.
void lvlMeasure(const int16_t* x, int n, bool input) {
  int32_t pk = 0;
  uint32_t clips = 0;
  for (int i = 0; i < n; i++) {
    int32_t v = x[i];
    if (v < 0) v = -v;
    if (v > pk) pk = v;
    if (v >= LVL_CLIP_THRESHOLD) clips++;
  }
  if (input) {
    for (int i = 0; i < n; i++) lvlInSumCur += x[i];   // v89
    lvlInCntCur += n;
    if (pk > lvlInPeakCur) lvlInPeakCur = pk;
    lvlInClipCur += clips;
    lvlInSeenCur = true;
  } else {
    if (pk > lvlOutPeakCur) lvlOutPeakCur = pk;
    lvlOutClipCur += clips;
    lvlOutSeenCur = true;
  }
}

// Called once a second from serviceBitrateStats().
void lvlRoll() {
  lvlInPeak = lvlInPeakCur;   lvlOutPeak = lvlOutPeakCur;
  lvlInDcPct = lvlInCntCur ? (float)((double)lvlInSumCur / lvlInCntCur / 32768.0 * 100.0) : 0.0f;   // v89
  lvlInSumCur = 0; lvlInCntCur = 0;
  lvlInClip = lvlInClipCur;   lvlOutClip = lvlOutClipCur;
  lvlInSeen = lvlInSeenCur;   lvlOutSeen = lvlOutSeenCur;
  lvlInPeakCur = lvlOutPeakCur = 0;
  lvlInClipCur = lvlOutClipCur = 0;
  lvlInSeenCur = lvlOutSeenCur = false;
  if (levelsLive && !consoleSetupActive()) {
    char line[120], a[16], b[16];
    fmtDbfs(a, sizeof(a), lvlInPeak, lvlInSeen);
    fmtDbfs(b, sizeof(b), lvlOutPeak, lvlOutSeen);
    snprintf(line, sizeof(line), "[LEVEL] in %s dBFS%s   out %s dBFS%s", a, lvlInClip ? " CLIPPING" : "",
             b, lvlOutClip ? " CLIPPING" : "");
    consoleAsyncLine(line);
  }
}

float peakToDbfs(int32_t pk) {
  if (pk <= 0) return -99.0f;
  return 20.0f * log10f((float)pk / 32768.0f);
}

void fmtDbfs(char* buf, size_t n, int32_t pk, bool seen) {
  if (!seen) snprintf(buf, n, "--");
  else if (pk <= 3) snprintf(buf, n, "<-80");
  else snprintf(buf, n, "%.1f", peakToDbfs(pk));
}

void generateToneSamples(int16_t* buf, int numSamples, float freqHz, uint8_t levelPercent) {
  float amplitude = (levelPercent / 100.0f) * 32000.0f; // headroom under full int16 scale
  float phaseIncrement = 2.0f * PI * freqHz / (float)SAMPLE_RATE;
  for (int i = 0; i < numSamples; i++) {
    buf[i] = (int16_t)(amplitude * sinf(tonePhase));
    tonePhase += phaseIncrement;
    if (tonePhase > 2.0f * PI) tonePhase -= 2.0f * PI; // keep it bounded, phase-continuous across calls
  }
}

unsigned long lastGeneratedAudioMs = 0;

void sendGeneratedAudio(float freqHz, uint8_t level) {
  // Same pacing gate streamMicToNetwork() already has for real mic
  // capture -- this path (testtone, unkey silence, unkey beeps, all of
  // which funnel through here) was missing it entirely, so it fired on
  // EVERY loop() iteration -- hundreds/thousands of times a second,
  // flooding the network far faster than the 10ms/frame the rest of the
  // system assumes. The receiver's jitter buffer would repeatedly hit
  // its "sequence jumped way forward" resync condition (built for
  // handling a real link outage, not a firehose), wiping its buffer and
  // forcing a refill each time -- producing exactly the on/off/on
  // dropout pattern seen on the scope during a sustained //tone,
  // even though the digital pipeline itself was never actually broken.
  unsigned long now = millis();
  if (now - lastGeneratedAudioMs < FRAME_DURATION_MS) return;
  if (now - lastGeneratedAudioMs > FRAME_DURATION_MS * MAX_CADENCE_CATCHUP_FRAMES) {
    lastGeneratedAudioMs = now; // first call or long gap -- resync
  } else {
    lastGeneratedAudioMs += FRAME_DURATION_MS; // fixed step, no drift; short stalls made up
  }

  generateToneSamples(txAudioBuf, SAMPLES_PER_PACKET, freqHz, level);
  sendAudioFrame(txAudioBuf);
}

void streamGeneratedTone() {
  sendGeneratedAudio(toneFreqHz, toneLevel); // used by //tone
}

void streamSilenceToNetwork() {
  sendGeneratedAudio(1.0f, 0); // freq is irrelevant at 0 level — still real audio frames,
                                // NOT the keepalive marker, so the remote COR_OUTPUT stays up
}

void sendUnkeyEndMarker() {
  opusFlushPending(); // v85: the last audio must arrive before the end marker
  sendControlPacket(AUDIO_PKT_ENDMARKER);
}

void serviceUnkeySequence() {
  if (unkeyPhase == UNKEY_PHASE_NONE) return;

  unsigned long elapsed = millis() - unkeyPhaseStartMs;

  switch (unkeyPhase) {
    case UNKEY_PHASE_PRE_DELAY:
      streamSilenceToNetwork();
      if (elapsed >= unkeyPreDelayMs) {
        unkeyPhase = UNKEY_PHASE_TONE;
        unkeyPhaseStartMs = millis();
        unkeyBeepIndex = 0;
        unkeyInGap = false;
      }
      break;
    case UNKEY_PHASE_TONE:
      if (unkeyInGap) {
        streamSilenceToNetwork();
        if (elapsed >= unkeyBeepGapMs) {
          unkeyInGap = false;
          unkeyPhaseStartMs = millis();
        }
      } else {
        sendGeneratedAudio(unkeyToneFreqHz, unkeyToneLevel);
        if (elapsed >= unkeyToneDurationMs) {
          unkeyBeepIndex++;
          if (unkeyBeepIndex >= unkeyBeepCount) {
            // All beeps done — move on.
            unkeyPhase = UNKEY_PHASE_POST_DELAY;
            unkeyPhaseStartMs = millis();
          } else {
            // Gap before the next beep.
            unkeyInGap = true;
            unkeyPhaseStartMs = millis();
          }
        }
      }
      break;
    case UNKEY_PHASE_POST_DELAY:
      streamSilenceToNetwork();
      if (elapsed >= unkeyPostDelayMs) {
        sendUnkeyEndMarker(); // tell the peer to drop COR_OUTPUT now, don't make them wait out the timeout
        unkeyPhase = UNKEY_PHASE_NONE; // done — falls through to keepalive next cycle
      }
      break;
    default:
      break;
  }
}

void serviceAudioKeepalive() {
  if (peerIP == IPAddress(0, 0, 0, 0)) return; // nowhere to send it

  unsigned long now = millis();
  if (now - lastAudioKeepaliveSentMs < effAudioKaMs()) return; // v87: slower with a v87+ remote
  lastAudioKeepaliveSentMs = now;

  sendControlPacket(AUDIO_PKT_KEEPALIVE);
}

void jbResyncTo(uint32_t seq) {
  for (int i = 0; i < JITTER_BUFFER_SLOTS; i++) jitterBuf[i].valid = false;
  jbExpectedSeq = seq;
  jbFilledCount = 0;
  jbBuffering = true;
  jbLateStreak = 0;
  jbOverSinceMs = 0;
  adpcmResetDecoder(); // discontinuity -- don't carry ADPCM state across it
  rsReset();           // v72: and don't play the old stream's leftover samples
}

// v84: adaptive target -- see jbTarget.
void jbNoteGlitch() {
  unsigned long now = millis();
  bool repeat = (jbLastGlitchMs != 0) && (now - jbLastGlitchMs) < JB_RAISE_WINDOW_MS;
  jbLastGlitchMs = now;
  if (jbMode != 0 || !repeat || jbTarget >= JB_TARGET_MAX) return;
  jbTarget++;
  jbRaises++;
  jbLastAdjustMs = now;
  jbLastGlitchMs = 0; // need two more before the next step
  Log.printf("[AUDIO] Jitter buffer raised to %u ms after repeated underruns\n", (unsigned)(jbTarget * FRAME_DURATION_MS));
}

void serviceJitterAdapt() {
  if (jbMode != 0 || jbTarget <= JB_TARGET_AUTO_MIN) return;
  unsigned long now = millis();
  unsigned long since = jbLastGlitchMs > jbLastAdjustMs ? jbLastGlitchMs : jbLastAdjustMs;
  if (now - since < JB_LOWER_QUIET_MS) return;
  jbTarget--;
  jbLowers++;
  jbLastAdjustMs = now;
  Log.printf("[AUDIO] Jitter buffer lowered to %u ms (10 min without underruns)\n", (unsigned)(jbTarget * FRAME_DURATION_MS));
}

void saveJitterMode(uint8_t mode) {
  prefs.begin("roip", false);
  prefs.putUChar("jitter", mode);
  prefs.end();
  jbMode = mode;
  jbTarget = mode ? mode : JB_TARGET_AUTO_MIN;
  jbLastGlitchMs = 0;
  jbLastAdjustMs = millis();
}

// Places a decoded frame into the jitter buffer's ring by sequence number,
// rather than playing it immediately. See the v63 policy note near
// JITTER_TARGET_DEPTH for underrun / loss / resync / trim behavior.
void jitterBufferPut(uint32_t seq, int16_t* decoded) {
  if (!jbActive) {
    jbActive = true;
    jbResyncTo(seq);
  }
  unsigned long prevPutMs = jbLastPutMs;
  jbLastPutMs = millis();
  if (jbUnderrunPending) {
    // First packet after an underrun. A short gap means the sender's
    // stream paused mid-transmission (a real glitch); a long one is just
    // the next transmission starting, which isn't a fault.
    jbUnderrunPending = false;
    unsigned long gap = jbLastPutMs - prevPutMs;
    if (gap < 1000) {
      faultLogAdd(FAULT_UNDERRUN, gap, nullptr);
      jbNoteGlitch(); // v84
    }
  }

  int32_t diff = (int32_t)(seq - jbExpectedSeq);
  if (diff >= JITTER_BUFFER_SLOTS || diff <= -JITTER_BUFFER_SLOTS) {
    // Huge jump either way: link outage, or sender reboot (txSeqNum
    // restarts at 0). Resync rather than wait out / reject it.
    if (instrumentationEnabled) {
      Log.print(F("[DIAG] JB resync (jump): expected "));
      Log.print(jbExpectedSeq);
      Log.print(F(" got "));
      Log.print(seq);
      Log.print(F(" @"));
      Log.println(jbLastPutMs);
    }
    faultLogAdd(FAULT_JUMP_RESYNC, (uint32_t)(diff < 0 ? -diff : diff), nullptr);
    jbResyncTo(seq);
  } else if (diff < 0) {
    jbPacketsDropped++; // duplicate, or arrived after its playout slot
    jbLateStreak++;
    if (instrumentationEnabled) {
      Log.print(F("[DIAG] JB late packet: expected "));
      Log.print(jbExpectedSeq);
      Log.print(F(" got "));
      Log.print(seq);
      Log.print(F(" (streak "));
      Log.print(jbLateStreak);
      Log.print(F(") @"));
      Log.println(jbLastPutMs);
    }
    if (jbLateStreak < JB_LATE_RESYNC_COUNT) return;
    // A run of late arrivals means playout is ahead of a live stream,
    // not that a stray duplicate showed up -- realign to it.
    jbLateResyncs++;
    jbNoteGlitch(); // v84
    faultLogAdd(FAULT_LATE_RESYNC, jbLateStreak, nullptr);
    jbResyncTo(seq);
  }
  jbLateStreak = 0;

  int slot = seq % JITTER_BUFFER_SLOTS;
  if (jitterBuf[slot].valid) {
    jbPacketsDropped++; // within the window, same slot already filled = duplicate
    return;
  }
  memcpy(jitterBuf[slot].samples, decoded, sizeof(jitterBuf[slot].samples));
  jitterBuf[slot].valid = true;
  jbFilledCount++;
  jbPacketsReceived++;
}

// Writes one 10ms mono frame to I2S as stereo (L=R). I2S is configured
// RIGHT_LEFT, so 160 mono samples must become 320 int16s to clock out a
// real 10ms -- see the v12/v13 mono/stereo fix history. Non-blocking,
// with the v60 bounded retry for short writes.
// v74: brings the DAC queue estimate up to `now`; counts a dry-out.
void dacEstConsume(unsigned long now) {
  if (dacEstAtMs == 0) {          // first write ever: the queue starts empty
    dacEstAtMs = now;
    dacEstQueueMs = 0;
    return;
  }
  dacEstQueueMs -= (long)(now - dacEstAtMs);
  dacEstAtMs = now;
  if (dacEstQueueMs < 0) {
    tsDacStarveCount++;           // the DAC played silence for -dacEstQueueMs ms
    faultLogAdd(FAULT_DAC_DRY, (uint32_t)(-dacEstQueueMs), nullptr);
    dacEstQueueMs = 0;
  }
}

// v98: mute or unmute the ES8311 DAC (only writes when it changes)
void setDacMute(bool mute) {
  if (mute == dacMuted) return;
  codecWriteReg(ES8311_REG_DAC_MUTE, mute ? ES8311_DAC_MUTE_BITS : 0x00);
  dacMuted = mute;
  if (mute) idleMuteCount++;
  if (instrumentationEnabled) {
    Log.print(mute ? F("[DIAG] DAC muted (idle) @") : F("[DIAG] DAC unmuted @"));
    Log.println(millis());
  }
}

// v98: called for every frame going to the DAC, after the output filters
void serviceIdleMute(const int16_t* frame, int n, unsigned long now) {
  if (!idleMuteEnabled) { setDacMute(false); return; }
  int16_t peak = 0;
  for (int i = 0; i < n; i++) { int16_t a = frame[i] < 0 ? (int16_t)-(frame[i] + 1) : frame[i]; if (a > peak) peak = a; }
  if (peak > IDLE_MUTE_THRESHOLD || corOutputActive) {
    dacLastSoundMs = now;
    setDacMute(false);            // this frame plays after the DAC queue, so the unmute is ahead of it
  } else if (now - dacLastSoundMs >= idleMuteHangMs) {
    setDacMute(true);
  }
}

void writePlayoutFrame(const int16_t* mono, unsigned long now) {
  dacEstConsume(now);
  if (i2sPlayoutPrimed && (tsDacQueueMinMs < 0 || dacEstQueueMs < tsDacQueueMinMs)) tsDacQueueMinMs = dacEstQueueMs;
  dacEstQueueMs += FRAME_DURATION_MS;
  static int16_t txStereoPlayout[SAMPLES_PER_PACKET * 2];
  // v76: pre-emphasis / low-pass, if on. Runs on every frame written, silence
  // and primes included, so the filter state stays continuous.
  static int16_t filtered[SAMPLES_PER_PACKET];
  afProcessOutput(mono, filtered, SAMPLES_PER_PACKET);
  lvlMeasure(filtered, SAMPLES_PER_PACKET, false); // v83: level meter
  serviceIdleMute(filtered, SAMPLES_PER_PACKET, now);  // v98
  for (int i = 0; i < SAMPLES_PER_PACKET; i++) {
    txStereoPlayout[i * 2] = filtered[i];
    txStereoPlayout[i * 2 + 1] = filtered[i];
  }

  size_t bytesWritten = 0;
  i2s_write(I2S_NUM_0, txStereoPlayout, sizeof(txStereoPlayout), &bytesWritten, 0);

  if (bytesWritten < sizeof(txStereoPlayout)) {
    faultLogAdd(FAULT_I2S_SHORT, bytesWritten, nullptr);
    size_t totalWritten = bytesWritten;
    int retries = 0;
    while (totalWritten < sizeof(txStereoPlayout) && retries < 20) {
      size_t moreWritten = 0;
      i2s_write(I2S_NUM_0,
                ((uint8_t*)txStereoPlayout) + totalWritten,
                sizeof(txStereoPlayout) - totalWritten,
                &moreWritten, 0);
      totalWritten += moreWritten;
      retries++;
    }
    if (instrumentationEnabled) {
      Log.print(F("[DIAG] I2S OUTPUT short write: first pass "));
      Log.print(bytesWritten);
      Log.print(F("/"));
      Log.print(sizeof(txStereoPlayout));
      Log.print(F(" bytes, recovered "));
      Log.print(totalWritten);
      Log.print(F("/"));
      Log.print(sizeof(txStereoPlayout));
      Log.print(F(" after "));
      Log.print(retries);
      Log.print(F(" retries @"));
      Log.println(now);
    }
  }
}

// ============================================================================
// CLOCK-DRIFT RESAMPLING (v72)
//
// The sender's ADC and this board's DAC run on two different crystals, so
// over a long transmission the sender delivers slightly more or fewer than
// 16000 samples per second of OUR time (typically up to ~40 ppm apart,
// i.e. one whole 10 ms frame every ~4 minutes). Before v72 that showed up
// as the jitter buffer slowly filling (then a whole frame dropped by the
// latency trim) or draining (then an underrun / re-buffer) -- an audible
// 10 ms step either way.
//
// Now playout reads its input through a small sample FIFO at a variable
// rate: each 10 ms tick still writes exactly 160 samples to the DAC, but
// consumes 160 x rsStep input samples, using linear interpolation between
// neighbouring samples. rsStep = 1 + a correction of up to +/-500 ppm,
// steered by the smoothed buffer depth against JITTER_TARGET_DEPTH:
//   buffer filling (sender's clock fast)  -> read slightly faster
//   buffer draining (sender's clock slow) -> read slightly slower
// 500 ppm is a pitch change of under 1 cent (a semitone is 100 cents) --
// inaudible -- yet more than 10x the largest real crystal mismatch, so the
// buffer simply never drifts far enough to need a frame-sized correction.
// The latency trim and underrun handling stay as backstops for real
// network events (sender stalls, bursts), which this isn't meant to fix.
//
// Latency: the FIFO keeps about one frame of look-ahead, but that frame is
// counted in the depth the controller holds at target, so total latency
// is unchanged from v71.
// ============================================================================
const int RS_FIFO_SAMPLES = SAMPLES_PER_PACKET * 4;
const float RS_MAX_PPM = 500.0f;        // correction limit
const float RS_PPM_PER_FRAME = 200.0f;  // gain: ppm per frame of depth error (outside the deadband)
const float RS_DEADBAND_FRAMES = 0.5f;  // ignore depth wander smaller than this
const float RS_DEPTH_ALPHA = 1.0f / 256.0f; // depth smoothing per 10 ms tick (~2.5 s time constant)

int16_t rsFifo[RS_FIFO_SAMPLES];
int rsFifoCount = 0;       // samples held
float rsPos = 0.0f;        // fractional read position into rsFifo (0 <= rsPos < 1 between ticks)
float rsStep = 1.0f;       // input samples consumed per output sample
float rsPpm = 0.0f;        // current correction, for //net and //diag
float rsDepthAvg = 0.0f;   // smoothed depth in frames (jitter buffer + FIFO)
bool rsDepthAvgValid = false;
bool rsEnabled = true;     // //driftcorrect,on|off (not saved -- for A/B testing)
bool rsTickHadReal = false; // a real (not concealed) frame went into this tick's output

void rsReset() {
  rsFifoCount = 0;
  rsPos = 0.0f;
  rsDepthAvgValid = false; // re-learn depth from the next stream's start
  // rsPpm is left to slew back toward 0 on its own: every new transmission
  // starts from a freshly filled buffer (depth = target), so accumulated
  // drift only matters within one long continuous stream.
}

void rsAppend(const int16_t* samples) {
  if (rsFifoCount + SAMPLES_PER_PACKET > RS_FIFO_SAMPLES) return; // can't happen in normal flow; stay safe
  memcpy(rsFifo + rsFifoCount, samples, SAMPLES_PER_PACKET * sizeof(int16_t));
  rsFifoCount += SAMPLES_PER_PACKET;
}

// Update the smoothed depth and the correction once per tick, before pulling.
void rsUpdateControl() {
  float depth = (float)jbFilledCount + (float)rsFifoCount / (float)SAMPLES_PER_PACKET;
  if (!rsDepthAvgValid) {
    rsDepthAvg = depth;
    rsDepthAvgValid = true;
  } else {
    rsDepthAvg += RS_DEPTH_ALPHA * (depth - rsDepthAvg);
  }
  if (!rsEnabled) {
    rsPpm = 0.0f;
    rsStep = 1.0f;
    return;
  }
  float err = rsDepthAvg - (float)jbTarget;
  float target = 0.0f;
  if (err > RS_DEADBAND_FRAMES) target = (err - RS_DEADBAND_FRAMES) * RS_PPM_PER_FRAME;
  else if (err < -RS_DEADBAND_FRAMES) target = (err + RS_DEADBAND_FRAMES) * RS_PPM_PER_FRAME;
  if (target > RS_MAX_PPM) target = RS_MAX_PPM;
  if (target < -RS_MAX_PPM) target = -RS_MAX_PPM;
  // Slew-limit the correction itself so the rate never jumps audibly.
  const float maxSlew = 2.0f; // ppm per tick = 200 ppm/s
  if (target > rsPpm + maxSlew) rsPpm += maxSlew;
  else if (target < rsPpm - maxSlew) rsPpm -= maxSlew;
  else rsPpm = target;
  rsStep = 1.0f + rsPpm * 1.0e-6f;
}

// Moves the next frame from the jitter buffer into the FIFO. Same three
// cases as v63-v71 playout: real frame, concealed loss (silence), or
// underrun (nothing buffered -> start re-buffering, nothing appended).
// Returns false on underrun.
bool jbTakeFrame(unsigned long now) {
  static int16_t silence[SAMPLES_PER_PACKET] = {0};
  int slot = jbExpectedSeq % JITTER_BUFFER_SLOTS;

  if (jitterBuf[slot].valid) {
    rsAppend(jitterBuf[slot].samples);
    jitterBuf[slot].valid = false;
    if (jbFilledCount > 0) jbFilledCount--;
    jbExpectedSeq++;
    rsTickHadReal = true;
    return true;
  }
  if (jbFilledCount == 0) {
    // UNDERRUN: nothing buffered at all, so this isn't a lost packet --
    // the stream is late (sender stall) or has ended. Hold position and
    // re-buffer instead of racing ahead of a stream that's still coming.
    jbUnderruns++;
    jbBuffering = true;
    jbUnderrunPending = true;
    if (instrumentationEnabled) {
      Log.print(F("[DIAG] JB underrun -> re-buffering at seq "));
      Log.print(jbExpectedSeq);
      Log.print(F(" @"));
      Log.println(now);
    }
    return false;
  }
  // Genuine loss: this frame is missing but later ones are already here.
  jbPacketsConcealed++;
  faultLogAdd(FAULT_CONCEALED, jbExpectedSeq, nullptr);
  jbExpectedSeq++;
  rsAppend(silence);
  if (instrumentationEnabled) {
    Log.print(F("[DIAG] playout CONCEALED lost frame @"));
    Log.println(now);
  }
  return true;
}

// Steady 10ms playout clock -- deliberately decoupled from packet arrival
// timing, which is the whole point of a jitter buffer. ALWAYS writes a
// frame to I2S every tick once active (real audio or silence), never
// skips one -- starving I2S produced audible onset transients in earlier
// versions.
void serviceJitterPlayout() {
  if (!jbActive) return;

  unsigned long now = millis();
  if (now - lastPlayoutMs < FRAME_DURATION_MS) return;

  static int16_t silence[SAMPLES_PER_PACKET] = {0};
  static int16_t out[SAMPLES_PER_PACKET];

  // v74: how late this tick is against its 10 ms schedule (statistics).
  if (i2sPlayoutPrimed) {
    uint32_t late = (uint32_t)(now - lastPlayoutMs - FRAME_DURATION_MS);
    if (late > tsLateMaxBoot) tsLateMaxBoot = late;
    if (late > tsLateMaxCur) tsLateMaxCur = late;
  }
  bool clockResync = false;
  if (now - lastPlayoutMs > FRAME_DURATION_MS * MAX_CADENCE_CATCHUP_FRAMES) {
    lastPlayoutMs = now; // too far behind (or first call) -- resync the clock
    clockResync = i2sPlayoutPrimed;
  } else {
    lastPlayoutMs += FRAME_DURATION_MS; // fixed step -- a short stall gets made up next passes
  }

  // v74: after a stall long enough to resync the clock, the DAC has played
  // its whole queue, and from v63-v73 writing one frame per tick then left
  // it at about one frame for good -- no stall tolerance from then on.
  // Refill it to the normal depth (the frame written below makes it
  // dacPrimeFrames + 1, same as after the first prime).
  if (clockResync) {
    dacEstConsume(now);
    while (dacEstQueueMs < (long)dacPrimeFrames * (long)FRAME_DURATION_MS) writePlayoutFrame(silence, now);
  }
  // v74: live //dacprime change. Larger: queue the extra frames now (one
  // short gap). Smaller: skip that many writes (one short skip).
  if (i2sPlayoutPrimed && dacPrimeAdjust > 0) {
    for (int i = 0; i < dacPrimeAdjust; i++) writePlayoutFrame(silence, now);
    dacPrimeAdjust = 0;
  }

  if (!i2sPlayoutPrimed) {
    for (int i = 0; i < dacPrimeFrames; i++) writePlayoutFrame(silence, now);
    i2sPlayoutPrimed = true;
  }

  if (jbBuffering) {
    bool reachedTarget = (jbFilledCount >= jbTarget);
    bool streamEnded = (jbFilledCount > 0) && (now - jbLastPutMs > JB_BUFFER_DRAIN_MS);
    if (!reachedTarget && !streamEnded) {
      memcpy(scopeOutSamples, silence, sizeof(scopeOutSamples));
      writePlayoutFrame(silence, now); // hold jbExpectedSeq -- don't burn sequence numbers while waiting
      return;
    }
    jbBuffering = false;
    rsFifoCount = 0;            // start the new stretch of audio clean
    rsPos = 0.0f;
    rsDepthAvgValid = false;
  }

  // Latency trim: only when depth has stayed well ABOVE target for a while.
  // (Backstop for network bursts -- clock drift alone no longer gets here.)
  if (jbFilledCount > jbTarget + JB_TRIM_MARGIN) {
    if (jbOverSinceMs == 0) {
      jbOverSinceMs = now;
    } else if (now - jbOverSinceMs >= JB_TRIM_SUSTAIN_MS) {
      int trimSlot = jbExpectedSeq % JITTER_BUFFER_SLOTS;
      if (jitterBuf[trimSlot].valid) {
        jitterBuf[trimSlot].valid = false;
        if (jbFilledCount > 0) jbFilledCount--;
      }
      jbExpectedSeq++;
      jbTrimCount++;
      faultLogAdd(FAULT_TRIM, 0, nullptr);
      jbOverSinceMs = 0;
    }
  } else {
    jbOverSinceMs = 0;
  }

  rsUpdateControl();

  // Pull frames until the FIFO covers this tick: the interpolation reads up
  // to sample floor(rsPos + 159 * rsStep) + 1.
  rsTickHadReal = false;
  int need = (int)(rsPos + (float)(SAMPLES_PER_PACKET - 1) * rsStep) + 2;
  bool underrun = false;
  while (rsFifoCount < need) {
    if (!jbTakeFrame(now)) { underrun = true; break; }
  }

  if (underrun) {
    // Play out whatever is left (the tail of the transmission), pad with
    // silence, and start clean when the stream resumes.
    int n = rsFifoCount < SAMPLES_PER_PACKET ? rsFifoCount : SAMPLES_PER_PACKET;
    memcpy(out, rsFifo, n * sizeof(int16_t));
    for (int i = n; i < SAMPLES_PER_PACKET; i++) out[i] = 0;
    rsFifoCount = 0;
    rsPos = 0.0f;
  } else {
    // Variable-rate read with linear interpolation.
    float pos = rsPos;
    for (int i = 0; i < SAMPLES_PER_PACKET; i++) {
      int idx = (int)pos;
      float frac = pos - (float)idx;
      float v = (float)rsFifo[idx] + frac * (float)(rsFifo[idx + 1] - rsFifo[idx]);
      out[i] = (int16_t)(v >= 0.0f ? v + 0.5f : v - 0.5f);
      pos += rsStep;
    }
    int used = (int)pos;
    rsPos = pos - (float)used;
    if (used > rsFifoCount) used = rsFifoCount; // defensive
    rsFifoCount -= used;
    if (rsFifoCount > 0) memmove(rsFifo, rsFifo + used, rsFifoCount * sizeof(int16_t));
  }

  // TEMPORARY DIAGNOSTIC (v59): sudden departure of a real frame's peak
  // from its recent baseline flags corrupted sample data independent of
  // sequencing.
  static int32_t jbSampleBaselineMaxAbs = -1; // -1 = no baseline yet
  if (rsTickHadReal && !underrun) {
    int32_t frameMaxAbs = 0;
    for (int i = 0; i < SAMPLES_PER_PACKET; i++) {
      int32_t v = out[i];
      if (v < 0) v = -v;
      if (v > frameMaxAbs) frameMaxAbs = v;
    }
    if (jbSampleBaselineMaxAbs >= 0) {
      int32_t lo = jbSampleBaselineMaxAbs / 3;
      int32_t hi = jbSampleBaselineMaxAbs * 3;
      if (instrumentationEnabled && (frameMaxAbs < lo || frameMaxAbs > hi)) {
        Log.print(F("[DIAG] playout SAMPLE ANOMALY: peak="));
        Log.print(frameMaxAbs);
        Log.print(F(" baseline="));
        Log.print(jbSampleBaselineMaxAbs);
        Log.print(F(" @"));
        Log.println(now);
      }
    }
    jbSampleBaselineMaxAbs = (jbSampleBaselineMaxAbs < 0) ? frameMaxAbs
                                                           : (jbSampleBaselineMaxAbs * 7 + frameMaxAbs) / 8;
  }

  memcpy(scopeOutSamples, out, sizeof(scopeOutSamples)); // for PAGE_SCOPE_OUT
  if (dacPrimeAdjust < 0) {
    dacPrimeAdjust++; // //dacprime lowered: drop this frame to shrink the DAC queue by one
    return;
  }
  writePlayoutFrame(out, now);
}

// Recomputes measuredLossPct from the delta since the last check, every
// LOSS_CHECK_INTERVAL_MS. A delta (not a lifetime ratio) so the number
// reflects current conditions, not a long-run average dragged down by
// one bad minute an hour ago.
uint32_t lastLossCheckDropped = 0;
uint32_t lastLossCheckUnderruns = 0;
uint32_t lastLossCheckTrims = 0;
uint32_t lastLossCheckLateResyncs = 0;

void updateLossRate() {
  unsigned long now = millis();
  if (now - lastLossCheckMs < LOSS_CHECK_INTERVAL_MS) return;
  lastLossCheckMs = now;

  uint32_t deltaReceived = jbPacketsReceived - lastLossCheckReceived;
  uint32_t deltaConcealed = jbPacketsConcealed - lastLossCheckConcealed;
  uint32_t deltaDropped = jbPacketsDropped - lastLossCheckDropped;
  uint32_t deltaUnderruns = jbUnderruns - lastLossCheckUnderruns;
  uint32_t deltaTrims = jbTrimCount - lastLossCheckTrims;
  uint32_t deltaLateResyncs = jbLateResyncs - lastLossCheckLateResyncs;
  lastLossCheckReceived = jbPacketsReceived;
  lastLossCheckConcealed = jbPacketsConcealed;
  lastLossCheckDropped = jbPacketsDropped;
  lastLossCheckUnderruns = jbUnderruns;
  lastLossCheckTrims = jbTrimCount;
  lastLossCheckLateResyncs = jbLateResyncs;

  // Raw counts, gated behind //diag,on. Note underruns (late/ended stream)
  // are deliberately NOT counted as loss -- only frames concealed while
  // later frames were already buffered are.
  if (diagVerbose && (deltaReceived > 0 || deltaConcealed > 0 || deltaDropped > 0 ||
                      deltaUnderruns > 0 || deltaTrims > 0 || deltaLateResyncs > 0)) {
    Log.print(F("Jitter buffer @"));
    Log.print(now);
    Log.print(F("ms: received="));
    Log.print(deltaReceived);
    Log.print(F(" concealed="));
    Log.print(deltaConcealed);
    Log.print(F(" dropped="));
    Log.print(deltaDropped);
    Log.print(F(" underruns="));
    Log.print(deltaUnderruns);
    Log.print(F(" trims="));
    Log.print(deltaTrims);
    Log.print(F(" lateResyncs="));
    Log.print(deltaLateResyncs);
    Log.print(F(" depth="));
    Log.print(jbFilledCount);
    Log.print(F(" avgDepth="));
    Log.print(rsDepthAvg, 2);
    Log.print(F(" drift="));
    Log.print(rsPpm, 1);
    Log.println(F("ppm (last ~2s)"));
  }

  uint32_t total = deltaReceived + deltaConcealed;
  if (total == 0) return; // no traffic this window — keep last known value rather than claim 0%
  measuredLossPct = (uint8_t)((deltaConcealed * 100UL) / total);
}

// ============================================================================
// ADAPTIVE BITRATE — steps opusBitrate between the three tiers defined
// above based on what the PEER reports about loss on OUR outbound audio
// (peerReportedLossPct, arriving via the heartbeat channel). Asymmetric
// hysteresis on purpose: quick to protect quality when things get worse,
// slow to declare "recovered" — standard practice for any adaptive
// bitrate scheme, avoids audibly flapping back and forth near a
// threshold. Pure state machine, no Opus-specific code — fully testable
// independent of whether Opus itself is wired up yet.
// ============================================================================

const uint8_t ADAPTIVE_DOWN_THRESHOLD_PCT = 3;
const uint8_t ADAPTIVE_UP_THRESHOLD_PCT = 1;
const uint8_t ADAPTIVE_DOWN_STREAK_NEEDED = 2; // consecutive bad reports before stepping down (~4s)
const uint8_t ADAPTIVE_UP_STREAK_NEEDED = 5;   // consecutive good reports before stepping up (~10s)
const uint32_t ADAPTIVE_CHECK_INTERVAL_MS = 2000;

uint8_t adaptiveDownStreak = 0;
uint8_t adaptiveUpStreak = 0;
unsigned long lastAdaptiveCheckMs = 0;

void applyTier(AdaptiveTier t) {
  currentTier = t;
  if (t == TIER_GOOD) opusBitrate = OPUS_BITRATE_GOOD;
  else if (t == TIER_DEGRADED) opusBitrate = OPUS_BITRATE_DEGRADED;
  else opusBitrate = OPUS_BITRATE_POOR;
  applyOpusBitrate(); // no-op until Opus is actually wired up — see stub note below
}

void serviceAdaptiveCodec() {
  if (!adaptiveCodecEnabled) return;
  if (audioCodecMode != AUDIO_PKT_OPUS) return; // bitrate stepping is an Opus-only concept
  if (lastPeerLossReportMs == 0) return;         // haven't heard from peer yet

  unsigned long now = millis();
  if (now - lastAdaptiveCheckMs < ADAPTIVE_CHECK_INTERVAL_MS) return;
  lastAdaptiveCheckMs = now;

  if (peerReportedLossPct >= ADAPTIVE_DOWN_THRESHOLD_PCT) {
    adaptiveDownStreak++;
    adaptiveUpStreak = 0;
    if (adaptiveDownStreak >= ADAPTIVE_DOWN_STREAK_NEEDED && currentTier != TIER_POOR) {
      applyTier(currentTier == TIER_GOOD ? TIER_DEGRADED : TIER_POOR);
      adaptiveDownStreak = 0;
      Log.print(F("Adaptive: peer reports "));
      Log.print(peerReportedLossPct);
      Log.println(F("% loss — stepping Opus bitrate down."));
    }
  } else if (peerReportedLossPct <= ADAPTIVE_UP_THRESHOLD_PCT) {
    adaptiveUpStreak++;
    adaptiveDownStreak = 0;
    if (adaptiveUpStreak >= ADAPTIVE_UP_STREAK_NEEDED && currentTier != TIER_GOOD) {
      applyTier(currentTier == TIER_POOR ? TIER_DEGRADED : TIER_GOOD);
      adaptiveUpStreak = 0;
      Log.println(F("Adaptive: link recovered — stepping Opus bitrate up."));
    }
  } else {
    adaptiveDownStreak = 0; // dead zone between thresholds — hold steady
    adaptiveUpStreak = 0;
  }
}

// v85: Opus receive. A packet holds 1 or 2 frames of 10 ms, put in the jitter
// buffer as that many slots from its sequence number. If exactly one packet's
// worth (1 or 2 frames) is missing just before this one and hasn't been
// played yet, it is rebuilt from this packet first: from its FEC data, or by
// Opus's concealment if it has none. Libopus requires that order (the lost
// packet, then this one).
uint32_t opusRxNextSeq = 0;        // sequence expected after the last Opus packet
bool opusRxNextValid = false;
uint32_t opusFecRecovered = 0;     // frames rebuilt (for //net)

void receiveOpusPacket(uint32_t seq, const uint8_t* payload, int len) {
  static int16_t pcm[OPUS_MAX_SAMPLES];
  if (opusRxNextValid) {
    int32_t gap = (int32_t)(seq - opusRxNextSeq);       // frames missing
    int32_t ahead = (int32_t)(opusRxNextSeq - jbExpectedSeq);
    if (gap >= 1 && gap <= 2 && jbActive && ahead >= 0) {
      int n = opusDecodeBlock(payload, len, pcm, gap * SAMPLES_PER_PACKET, true);
      if (n == gap * SAMPLES_PER_PACKET) {
        for (int f = 0; f < gap; f++) jitterBufferPut(opusRxNextSeq + f, pcm + f * SAMPLES_PER_PACKET);
        opusFecRecovered += gap;
      }
    }
  }
  int n = opusDecodeBlock(payload, len, pcm, OPUS_MAX_SAMPLES, false);
  int frames = n / SAMPLES_PER_PACKET;
  if (frames < 1) return;
  for (int f = 0; f < frames; f++) jitterBufferPut(seq + f, pcm + f * SAMPLES_PER_PACKET);
  int32_t d = (int32_t)(seq + frames - opusRxNextSeq);
  if (!opusRxNextValid || d > 0 || d < -64) opusRxNextSeq = seq + frames; // not moved back by a late packet
  opusRxNextValid = true;
}

void serviceIncomingAudio() {
  // Drain every packet actually waiting in the socket buffer this pass,
  // not just one. A single packet-per-call was fine when loop() reliably
  // kept pace with the 10ms packet rate, but any stretch where loop()
  // runs slower (e.g. the ~34ms DCN-triggered display redraw, several in
  // a row during a typing burst) lets packets back up faster than a
  // one-per-pass drain can clear them. The W5500's per-socket RX buffer
  // is a modest 2KB by default -- comfortably enough for brief delays,
  // but a sustained backlog during a burst can genuinely fill it and the
  // chip silently drops anything arriving after that: real, permanent
  // loss, not just delay, which is exactly what the jitter-buffer
  // sequence-gap diagnostic showed growing in steps during DCN typing.
  // Catching up in full on whichever pass finally gets a chance to run
  // closes that window instead of trickling the backlog out one frame
  // per loop() iteration while more packets keep arriving.
  // Capped, not a bare while(true): a flood or misbehaving sender
  // shouldn't be able to starve the rest of loop() indefinitely. 32 is
  // generous headroom over the worst backlog actually observed (the
  // ~46ms worst-case delay measured only backs up 4-5 packets).
  int drained = 0;
  for (; drained < 32; drained++) {
    int packetSize = audioUdp.parsePacket();
    if (packetSize <= 0) break;
    brCount(BR_AUDIO, false, (uint32_t)packetSize, BR_UDP_HDR);

    // v91: the whole packet, then checked and opened (secure links)
    static uint8_t araw[1500];
    static uint8_t apkt[1500];
    int rawLen = audioUdp.read(araw, sizeof(araw));
    while (audioUdp.available()) audioUdp.read();
    if (rawLen < 1) continue;
    if (araw[0] == ECHO_MARK) { // v83: //looptest packet
      echoHandle(0, araw, rawLen < ECHO_LEN ? rawLen : ECHO_LEN, audioUdp.remoteIP(), audioUdp.remotePort());
      continue;
    }
    int plen = secOpenUdp(RSL_CH_AUDIO, araw, rawLen, apkt, sizeof(apkt));
    if (plen < 1) continue;
    notePeerSource(BR_AUDIO, audioUdp.remoteIP(), audioUdp.remotePort(), audioUdpPort); // v84 (v91: only once verified)
    int apos = 1;
    uint8_t type = apkt[0];

    if (type == AUDIO_PKT_KEEPALIVE) {
      // Not real audio — note the link's alive, but don't touch
      // lastRemotePacketMs (that would falsely assert COR_OUTPUT).
      lastAudioKeepaliveRxMs = millis();
      continue;
    }

    if (type == AUDIO_PKT_ENDMARKER) {
      // Peer's unkey sequence just finished — drop COR_OUTPUT right now
      // rather than waiting out the general-purpose audio timeout +
      // tail-hang. Deliberately does NOT touch lastRemotePacketMs.
      deassertCorOutput();
      continue;
    }

    if (type != AUDIO_PKT_PCM && type != AUDIO_PKT_ADPCM && type != AUDIO_PKT_ULAW && type != AUDIO_PKT_OPUS) {
      continue; // unknown type — drop rather than misinterpret
    }

    if (plen < apos + 4) continue;
    const uint8_t* header = apkt + apos;
    apos += 4;
    uint32_t seq = ((uint32_t)header[0] << 24) | ((uint32_t)header[1] << 16) | ((uint32_t)header[2] << 8) | header[3];

    lastRemotePacketMs = millis();
    lastIncomingCodec = type; // for the display's "incoming codec" flag — see serviceDisplay()

    uint8_t payload[SAMPLES_PER_PACKET * sizeof(int16_t)];
    int payloadLen = plen - apos;
    if (payloadLen > (int)sizeof(payload)) payloadLen = sizeof(payload);
    if (payloadLen <= 0) continue;
    memcpy(payload, apkt + apos, payloadLen);

    if (type == AUDIO_PKT_OPUS) { // v85: 10 or 20 ms, with lost-packet recovery
      receiveOpusPacket(seq, payload, payloadLen);
      continue;
    }

    int16_t decoded[SAMPLES_PER_PACKET];
    if (type == AUDIO_PKT_ADPCM) {
      adpcmDecodeBlock(payload, payloadLen, decoded);
    } else if (type == AUDIO_PKT_ULAW) {
      ulawDecodeBlock(payload, decoded);
    } else {
      memcpy(decoded, payload, sizeof(decoded));
    }

    jitterBufferPut(seq, decoded);
  }
  // TEMPORARY DIAGNOSTIC (v53): v52's fix (draining the full backlog
  // instead of one packet per pass) did NOT stop the seq-gap growth --
  // same pattern, unchanged. If packets were genuinely backing up in the
  // W5500's RX buffer, this loop should now be draining several per
  // call during a burst, and the sequence should stay intact. Logging
  // the actual drain count whenever it's >1 to see directly whether a
  // backlog is present at all -- if it's never more than 1 even during
  // a loss event, the packets aren't backing up, they're never arriving
  // at this board's socket in the first place: real network/PHY-level
  // loss, not a receive-loop problem, and no application-level fix can
  // help.
  if (instrumentationEnabled && drained > 1) {
    Log.print(F("[DIAG] drained "));
    Log.print(drained);
    Log.print(F(" audio packets in one pass @"));
    Log.print(millis());
    Log.println(F("ms"));
  }
}

// ============================================================================
// LINK HEARTBEAT — dedicated device-to-device "are you still there?" ping.
// Deliberately independent of both the audio stream and the DCN bridge:
// doesn't require DCN auth to succeed, doesn't require PTT_INPUT or
// remote audio to ever be active. This is what drives the D4/D23
// connection-status LED. Unauthenticated by design — informational only,
// doesn't gate DCN or audio in any way.
// ============================================================================

void serviceHeartbeat() {
  if (hubCmdRebootAtMs && (long)(millis() - hubCmdRebootAtMs) >= 0) {   // v99: //reboot from the hub, after its reply went out
    Con.println(F("Rebooting (hub command)..."));
    delay(100);
    ESP.restart();
  }
  if (peerIP != IPAddress(0, 0, 0, 0) && ethernetLinkOk()) {
    unsigned long now = millis();
    if (now - lastHeartbeatSentMs >= heartbeatSendIntervalMs) {
      lastHeartbeatSentMs = now;
      // v82: bytes 4-14 -- firmware version, where the peer's heartbeats
      // come from (as seen here), and where this board sends to.
      // v87: bytes 15-24 -- capabilities, GPIO state, and our intervals
      // (see LOW IDLE TRAFFIC).
      uint8_t gst = (gpioSeqState == 0xFF) ? 0 : gpioSeqState;
      uint16_t hb10 = (uint16_t)min((uint32_t)65535, heartbeatSendIntervalMs / 10);
      uint16_t gp10 = (uint16_t)min((uint32_t)65535, advGpioRefreshMs() / 10);
      uint16_t ka10 = (uint16_t)min((uint32_t)65535, advAudioKaMs() / 10);
      uint8_t pkt[HB_LEN_V87] = { HEARTBEAT_MARKER[0], HEARTBEAT_MARKER[1], measuredLossPct,
                          (uint8_t)(weHearFlags() | (dcnLinkUp() ? HEARS_DCN : 0) | (ser2Up ? HEARS_SER2 : 0)),
                          (uint8_t)atoi(FW_VERSION_NUM),
                          hbFromIP[0], hbFromIP[1], hbFromIP[2], hbFromIP[3],
                          (uint8_t)(hbFromPort >> 8), (uint8_t)(hbFromPort & 0xFF),
                          peerIP[0], peerIP[1], peerIP[2], peerIP[3],
                          (uint8_t)(HB_CAP_GPIO | HB_CAP_LOWTRAFFIC | HB_CAP_SER2 | HB_CAP_CMD),
                          gst, (uint8_t)(gpioTxSeq >> 8), (uint8_t)(gpioTxSeq & 0xFF),
                          (uint8_t)(hb10 >> 8), (uint8_t)(hb10 & 0xFF),
                          (uint8_t)(gp10 >> 8), (uint8_t)(gp10 & 0xFF),
                          (uint8_t)(ka10 >> 8), (uint8_t)(ka10 & 0xFF) };
      udpSendToPeer(heartbeatUdp, heartbeatUdpPort, pkt, sizeof(pkt));
      // The remote now knows our slow intervals (if we use them): only from
      // here on are they actually used (effGpioRefreshMs()/effAudioKaMs()).
      if (lowTrafficArmedMs == 0 && lowTrafficEligible()) lowTrafficArmedMs = now;
    }
  }

  int packetSize = heartbeatUdp.parsePacket();
  if (packetSize > 0) {
    brCount(BR_HB, false, (uint32_t)packetSize, BR_UDP_HDR);
    uint8_t raw[400];             // v99: room for a hub command (was 128)
    int rawLen = heartbeatUdp.read(raw, sizeof(raw));
    while (heartbeatUdp.available()) heartbeatUdp.read(); // drain if somehow longer than expected
    if (rawLen >= 1 && raw[0] == ECHO_MARK) { // v83: //looptest packet, not a heartbeat
      echoHandle(1, raw, rawLen, heartbeatUdp.remoteIP(), heartbeatUdp.remotePort());
      return;
    }
    uint8_t buf[320];             // v99: was 64
    int len = secOpenUdp(RSL_CH_HB, raw, rawLen, buf, sizeof(buf)); // v91: verified, or dropped
    if (len < 2) return;
    if (len >= 4 && buf[0] == HUBCMD_MARK0 && buf[1] == HUBCMD_MARK1) {   // v99: a hub command, not a heartbeat
      hubCmdHandle(buf, len);
      return;
    }
    // v82: where this heartbeat actually came from (the far site's public
    // address and port, after its router's NAT).
    hbFromIP = heartbeatUdp.remoteIP();
    hbFromPort = heartbeatUdp.remotePort();
    if (hbFromIP == peerIP) foTargetHbMs = millis(); // v90: failover -- the active site is answering
    notePeerSource(BR_HB, hbFromIP, hbFromPort, heartbeatUdpPort); // v84
    if (len >= 15) {
      peerFwVersion = buf[4];
      myPublicIP = IPAddress(buf[5], buf[6], buf[7], buf[8]);
      myPublicPort = ((uint16_t)buf[9] << 8) | buf[10];
      peerSendsTo = IPAddress(buf[11], buf[12], buf[13], buf[14]);
      peerAddrInfoValid = true;
    }
    // v87: capabilities, GPIO state and the remote's intervals.
    if (len >= HB_LEN_V87) {
      uint8_t caps = buf[15];
      if (!(caps & HB_CAP_LOWTRAFFIC)) lowTrafficArmedMs = 0;
      if ((caps & HB_CAP_LOWTRAFFIC) && !(peerCaps & HB_CAP_LOWTRAFFIC)) lastHeartbeatSentMs = 0; // tell it our rates now
      peerCaps = caps;
      peerHbIntervalMs = (((uint32_t)buf[19] << 8) | buf[20]) * 10;
      peerGpioRefreshMs = (((uint32_t)buf[21] << 8) | buf[22]) * 10;
      peerAudioKaMs = (((uint32_t)buf[23] << 8) | buf[24]) * 10;
      if (caps & HB_CAP_GPIO) applyPeerGpio(buf[16], ((uint16_t)buf[17] << 8) | buf[18], true);
    } else if (len >= 2) {
      peerCaps = 0; // older firmware (or it was reflashed back)
      peerHbIntervalMs = peerGpioRefreshMs = peerAudioKaMs = 0;
      lowTrafficArmedMs = 0;
    }
    // 3rd byte is the peer's reported loss rate on OUR outbound audio —
    // older firmware without it just sends 2 bytes, so len is checked
    // rather than assumed.
    if (len >= 3) {
      peerReportedLossPct = buf[2];
      lastPeerLossReportMs = millis();
    }
    if (len >= 4) { // v72+: what the peer is receiving from us
      peerHearsFlags = buf[3];
      peerHearsValid = true;
    }
    // TEMPORARY DIAGNOSTIC (v54): heartbeat arrives on a SEPARATE UDP
    // socket from audio, but over the SAME W5500 chip/SPI bus as
    // everything else, including DCN's own outbound TCP traffic. If
    // audio loss during DCN typing is really SPI/chip-level contention
    // (DCN's outbound write competing with this board's ability to
    // receive ANY incoming frame), heartbeat should show the same kind
    // of gaps at the same moments -- it's on a ~1000ms nominal cadence,
    // so a gap here is easy to spot and unambiguous either way.
    unsigned long nowHb = millis();
    if (lastHeartbeatRxMs != 0) {
      unsigned long gap = nowHb - lastHeartbeatRxMs;
      if (instrumentationEnabled && gap > 1200) { // >20% over the 1000ms nominal interval
        Log.print(F("[DIAG] heartbeat RX gap: "));
        Log.print(gap);
        Log.print(F("ms (expected ~1000ms) @"));
        Log.println(nowHb);
      }
    }
    // v86: the remote just came back -- dial the serial link now instead of
    // waiting out the backoff.
    if (!isLinkAlive() && !dcnClient.connected()) dcnDialSoon();
    lastHeartbeatRxMs = nowHb;
  }
}

// Edge-detects Ethernet link and peer heartbeat state for the fault log,
// so glitches can be read in context (e.g. a run of underruns right after
// PEER LOST). Cheap: one PHY status read and a millis() compare per pass.
// v66: does nothing at all while //faultlog is off (no SPI traffic, no
// state changes), and while on, checks only every FAULT_WATCH_INTERVAL_MS
// so the extra W5500 link read stays negligible. When logging is turned
// on, the first check just records the current state as the baseline --
// it doesn't log a spurious edge.
const unsigned long FAULT_WATCH_INTERVAL_MS = 100;

void serviceFaultWatch() {
  static bool primed = false;
  static bool ethWasUp = true;
  static bool peerWasAlive = false;
  static unsigned long lastWatchMs = 0;

  if (!faultLogEnabled) {
    primed = false; // re-baseline next time logging is turned on
    return;
  }
  unsigned long now = millis();
  if (primed && (now - lastWatchMs) < FAULT_WATCH_INTERVAL_MS) return;
  lastWatchMs = now;

  bool ethUp = (Ethernet.linkStatus() == LinkON);
  bool peerAlive = isLinkAlive();
  if (primed) {
    if (ethUp != ethWasUp) faultLogAdd(ethUp ? FAULT_ETH_UP : FAULT_ETH_DOWN, 0, nullptr);
    if (peerAlive != peerWasAlive) faultLogAdd(peerAlive ? FAULT_PEER_OK : FAULT_PEER_LOST, 0, nullptr);
  }
  ethWasUp = ethUp;
  peerWasAlive = peerAlive;
  primed = true;
}

bool isLinkAlive() {
  return lastHeartbeatRxMs != 0 && (millis() - lastHeartbeatRxMs) < peerHbTimeoutMs();
}

// ---- v87: LOW IDLE TRAFFIC helpers ----
// Heartbeat timeout: //hbtimeout, or 3.5 of the remote's advertised
// intervals if that's longer (a remote on //lowtraffic,max beats every 2 s).
uint32_t peerHbTimeoutMs() {
  uint32_t t = heartbeatTimeoutMs;
  if (peerHbIntervalMs > 0 && peerHbIntervalMs * 7 / 2 > t) t = peerHbIntervalMs * 7 / 2;
  return t;
}
// The slow intervals are used only once the remote has said it scales its
// timeouts to ours, and a heartbeat has told it ours.
bool lowTrafficActive() {
  return lowTrafficArmedMs != 0 && (peerCaps & HB_CAP_LOWTRAFFIC) && isLinkAlive() &&
         (millis() - lowTrafficArmedMs) >= 50;
}
uint32_t effGpioRefreshMs() { return lowTrafficActive() ? gpioRefreshMs : GPIO_REFRESH_INTERVAL_MS; }
uint32_t effAudioKaMs() { return lowTrafficActive() ? audioKaMs : AUDIO_KEEPALIVE_INTERVAL_MS; }
// What the heartbeat advertises: the slow rates as soon as the remote can take
// them, one heartbeat BEFORE they're used, so its timeouts are already longer
// when the refreshes slow down.
bool lowTrafficEligible() { return (peerCaps & HB_CAP_LOWTRAFFIC) && isLinkAlive(); }
uint32_t advGpioRefreshMs() { return lowTrafficEligible() ? gpioRefreshMs : GPIO_REFRESH_INTERVAL_MS; }
uint32_t advAudioKaMs() { return lowTrafficEligible() ? audioKaMs : AUDIO_KEEPALIVE_INTERVAL_MS; }
// GPIO outputs fail safe after this long with no state from the remote. Its
// heartbeats carry the state (v87+), so that's every heartbeat interval.
uint32_t gpioTimeoutMs() {
  uint32_t every = 0;
  if (peerGpioRefreshMs > 0) every = peerGpioRefreshMs;
  if ((peerCaps & HB_CAP_GPIO) && peerHbIntervalMs > 0 && (every == 0 || peerHbIntervalMs < every)) every = peerHbIntervalMs;
  uint32_t t = every * 5 / 2;
  return t > GPIO_TIMEOUT_MS ? t : GPIO_TIMEOUT_MS;
}
// The GPIO port itself (HEARS_GPIO): refreshes may be 20 s apart.
uint32_t gpioPortAliveMs() {
  uint32_t t = peerGpioRefreshMs * 5 / 2;
  return t > GPIO_TIMEOUT_MS ? t : GPIO_TIMEOUT_MS;
}
uint32_t audioAliveMs() {
  uint32_t t = peerAudioKaMs * 5 / 2;
  return t > AUDIO_RX_ALIVE_MS ? t : AUDIO_RX_ALIVE_MS;
}
// Idle traffic estimate, IP level, bits per second each way.
uint32_t idleBpsEstimate(uint32_t hbMs, uint32_t gpioMs, uint32_t kaMs, uint8_t kaSec, bool dcnUp, bool s2Up) {
  double bps = 0;
  bps += (HB_LEN_V87 + 28) * 8000.0 / (hbMs ? hbMs : 1000);
  bps += (3 + 28) * 8000.0 / (gpioMs ? gpioMs : 150);
  bps += (1 + 28) * 8000.0 / (kaMs ? kaMs : 2000);
  int tcp = (dcnUp ? 1 : 0) + (s2Up ? 1 : 0);
  bps += tcp * 2 * 40 * 8.0 / (kaSec ? kaSec : 10); // keepalive + its ACK
  return (uint32_t)(bps + 0.5);
}

// ============================================================================
// GPIO PASS-THROUGH — see pin map / config comments for the design notes.
// ============================================================================

// GPIO_IN_1/2 debounce -- same treatment as PTT_INPUT (see readPttInputDebounced()
// above) and for the same reason: a raw, unfiltered digitalRead() here feeds
// directly into the PAGE_SUMMARY dirty-check, so any noise/flicker on these
// pins forces a full ~34ms display redraw on every single loop() pass,
// completely independent of DCN or audio activity -- exactly what a v48 log
// showed happening from before DCN even connected. Confirmed via serial
// output showing zero page changes, ruling out the mode button, plus
// PTT_INPUT/mode button already being cleanly debounced or pulled-up-stable,
// leaving these two raw reads as the remaining plausible source.
const unsigned long GPIO_IN_DEBOUNCE_MS = 20;
bool gpioIn1RawLast = false;
unsigned long gpioIn1LastChangeMs = 0;
bool gpioIn1DebouncedState = false;
bool gpioIn2RawLast = false;
unsigned long gpioIn2LastChangeMs = 0;
bool gpioIn2DebouncedState = false;

bool readGpioIn1Debounced() {
  bool raw = digitalRead(PIN_GPIO_IN_1) == LOW;
  if (raw != gpioIn1RawLast) {
    gpioIn1RawLast = raw;
    gpioIn1LastChangeMs = millis();
  }
  if ((millis() - gpioIn1LastChangeMs) >= GPIO_IN_DEBOUNCE_MS) {
    gpioIn1DebouncedState = raw;
  }
  return gpioIn1DebouncedState;
}

bool readGpioIn2Debounced() {
  bool raw = digitalRead(PIN_GPIO_IN_2) == LOW;
  if (raw != gpioIn2RawLast) {
    gpioIn2RawLast = raw;
    gpioIn2LastChangeMs = millis();
  }
  if ((millis() - gpioIn2LastChangeMs) >= GPIO_IN_DEBOUNCE_MS) {
    gpioIn2DebouncedState = raw;
  }
  return gpioIn2DebouncedState;
}

void serviceGpioPassthrough() {
  gpioIn1Active = readGpioIn1Debounced();
  gpioIn2Active = readGpioIn2Debounced();
  if (gpioInForce[0] >= 0) gpioIn1Active = (gpioInForce[0] == 1); // //remotegpio1
  if (gpioInForce[1] >= 0) gpioIn2Active = (gpioInForce[1] == 1); // //remotegpio2

  uint8_t state = (gpioIn1Active ? 0x01 : 0x00) | (gpioIn2Active ? 0x02 : 0x00);
  unsigned long now = millis();

  // A real change: new sequence number, and schedule the repeats.
  if (state != gpioSeqState) {
    gpioSeqState = state;
    gpioTxSeq++;
    gpioChangeMs = now;
    gpioRepeatIdx = 0;
  }

  if (peerIP == IPAddress(0, 0, 0, 0) || !ethernetLinkOk()) return;

  bool changed = (state != lastGpioSentState);
  uint32_t refreshMs = effGpioRefreshMs();
  uint8_t repeats = (refreshMs > GPIO_REFRESH_INTERVAL_MS) ? GPIO_CHANGE_REPEAT_COUNT : 2; // v87
  bool repeatDue = !changed && gpioRepeatIdx < repeats &&
                   (now - gpioChangeMs) >= GPIO_CHANGE_REPEAT_MS[gpioRepeatIdx];
  bool refreshDue = (now - lastGpioSentMs) >= refreshMs;
  if (!changed && !repeatDue && !refreshDue) return;
  if (repeatDue) gpioRepeatIdx++;

  uint8_t pkt[3] = { state, (uint8_t)(gpioTxSeq >> 8), (uint8_t)(gpioTxSeq & 0xFF) };
  udpSendToPeer(gpioUdp, gpioUdpPort, pkt, sizeof(pkt));
  lastGpioSentMs = now; // counted as sent even when paused, so it doesn't retry every pass
  lastGpioSentState = state;
  if (instrumentationEnabled && changed) {
    Log.print(F("[DIAG] GPIO state change sent (0x"));
    Log.print(state, HEX);
    Log.print(F(", seq "));
    Log.print(gpioTxSeq);
    Log.print(F(") @"));
    Log.println(now);
  }
}

// Drives the output pins from the peer's last request, except where a
// //localgpio force is holding a pin.
void applyGpioOutputs() {
  gpioOut1Active = (gpioOutForce[0] >= 0) ? (gpioOutForce[0] == 1) : gpioPeerOut1;
  gpioOut2Active = (gpioOutForce[1] >= 0) ? (gpioOutForce[1] == 1) : gpioPeerOut2;
  // HIGH = active (drives U3/ULN2803A to sink) — see setupGpio() note.
  digitalWrite(PIN_GPIO_OUT_1, gpioOut1Active ? HIGH : LOW);
  digitalWrite(PIN_GPIO_OUT_2, gpioOut2Active ? HIGH : LOW);
}

void serviceIncomingGpio() {
  int packetSize = gpioUdp.parsePacket();
  if (packetSize <= 0) return;
  brCount(BR_GPIO, false, (uint32_t)packetSize, BR_UDP_HDR);

  uint8_t raw[64];
  int rawLen = gpioUdp.read(raw, sizeof(raw));
  while (gpioUdp.available()) gpioUdp.read(); // drain anything unexpected, stay defensive
  if (rawLen < 1) return;
  if (raw[0] == ECHO_MARK) { // v83: //looptest packet, not a GPIO state
    echoHandle(2, raw, rawLen, gpioUdp.remoteIP(), gpioUdp.remotePort());
    return;
  }
  uint8_t buf[16];
  int len = secOpenUdp(RSL_CH_GPIO, raw, rawLen, buf, sizeof(buf)); // v91: verified, or dropped
  if (len < 1) return;
  notePeerSource(BR_GPIO, gpioUdp.remoteIP(), gpioUdp.remotePort(), gpioUdpPort); // v84

  lastGpioPortRxMs = millis(); // v87: the GPIO port itself works (HEARS_GPIO)
  if (len >= 3) applyPeerGpio(buf[0], ((uint16_t)buf[1] << 8) | buf[2], true); // v72+ sender
  else applyPeerGpio(buf[0], 0, false);
}

// v87: a GPIO state from the remote, from a GPIO packet or a heartbeat.
// Both carry the same change number, so a delayed copy of an older state
// is ignored whichever way it came.
void applyPeerGpio(uint8_t state, uint16_t seq, bool hasSeq) {
  unsigned long now = millis();
  bool recentlyHeard = (lastGpioRxMs != 0) && (now - lastGpioRxMs) < gpioTimeoutMs();
  lastGpioRxMs = now; // any valid state means the channel is alive

  if (hasSeq) {
    if (gpioRxSeqValid && recentlyHeard) {
      int16_t d = (int16_t)(seq - gpioRxSeq);
      // Slightly older = delayed/reordered packet: ignore it. Far older =
      // the peer rebooted and restarted its count: accept it.
      if (d < 0 && d > -1000) {
        gpioStaleDropped++;
        return;
      }
    }
    gpioRxSeq = seq;
    gpioRxSeqValid = true;
  }

  gpioPeerOut1 = (state & 0x01) != 0;
  gpioPeerOut2 = (state & 0x02) != 0;
  applyGpioOutputs();
}

void serviceGpioTimeout() {
  if (lastGpioRxMs == 0) return; // never heard from the peer yet — nothing to time out
  if (millis() - lastGpioRxMs > gpioTimeoutMs()) {
    // Checked on the peer values, not the pins, so a forced output doesn't
    // make this repeat every pass. Forced outputs keep their forced state.
    if (gpioPeerOut1 || gpioPeerOut2) {
      gpioPeerOut1 = false;
      gpioPeerOut2 = false;
      applyGpioOutputs();
      Log.println(F("GPIO passthrough: no update from peer recently, failing outputs safe to idle"));
    }
  }
}

// ============================================================================
// LOCAL USB CONSOLE — password provisioning
//
// Password is set locally over the USB/UART0 console only, never over the
// network, exactly as specified: type
//     //setpassword,yourpassword
// and press enter. It's stored in NVS (survives reboot/power loss) and
// takes effect immediately for the next connection attempt — no reboot
// needed.
//
// SECURITY NOTE, stated plainly rather than buried: this is a bare
// shared-secret sent in cleartext over the TCP connection, with no
// mutual authentication (the accepting side checks the connecting side's
// password; the connecting side does not verify who it's actually
// talking to) and no protection against sniffing or replay if someone
// can see the link between sites. That's a reasonable trade-off if this
// only ever runs over a private/VPN'd path you control, and a real risk
// if the TCP port is reachable from the open internet. Your call given
// how these sites are actually networked — flagging it once here rather
// than repeating it below.
// ============================================================================

void loadDcnConfig() {
  prefs.begin("roip", true);   // read-only open
  dcnPassword = prefs.getString("dcnpass", DCN_DEFAULT_PASSWORD);
  String ipStr = prefs.getString("remoteip", "");
  // v90: failover
  foSiteText[1] = prefs.getString("remoteip2", "");
  foPass[1] = prefs.getString("dcnpass2", "");
  foSite2Port = prefs.getUShort("remoteport2", 0);   // v91
  secEncrypt = prefs.getBool("secenc", false);       // v91
  secLegacy = prefs.getBool("seclegacy", false);     // v91
  displayKey = prefs.getBool("dispkey", false);      // v95 (v97: off by default)
  foEnabled = prefs.getBool("failover", true);
  foTriesPerSite = prefs.getUChar("fotries", FO_TRIES_DEFAULT);
  if (foTriesPerSite < 3 || foTriesPerSite > 20) foTriesPerSite = FO_TRIES_DEFAULT;
  dcnRemotePort = prefs.getUShort("remoteport", DCN_DEFAULT_REMOTE_PORT);
  dcnLocalPort = prefs.getUShort("localport", DCN_DEFAULT_LOCAL_PORT);
  rxAudioLevel = prefs.getUChar("rxlevel", AUDIO_LEVEL_DEFAULT);
  micInputLevelDb = prefs.getUChar("miclevel", 0);
  audioInEmph = prefs.getUChar("audioin", AUDIO_IN_EMPH_DEFAULT);    // v90 defaults: de in, pre out
  audioOutEmph = prefs.getUChar("audioout", AUDIO_OUT_EMPH_DEFAULT);
  if (audioInEmph > EMPH_DE) audioInEmph = AUDIO_IN_EMPH_DEFAULT;
  if (audioOutEmph > EMPH_DE) audioOutEmph = AUDIO_OUT_EMPH_DEFAULT;
  rxHpfEnabled = prefs.getBool("rxhpf", false);
  plFilterEnabled = prefs.getBool("plfilter", false);   // v90
  plFilterOutEnabled = prefs.getBool("plfout", false);   // v100
  idleMuteEnabled = prefs.getBool("idlemute", true);    // v98
  idleMuteHangMs = prefs.getUInt("idlemutems", IDLE_MUTE_HANG_DEFAULT_MS);
  if (idleMuteHangMs < 200 || idleMuteHangMs > 10000) idleMuteHangMs = IDLE_MUTE_HANG_DEFAULT_MS;
  txLpfEnabled = prefs.getBool("txlpf", false);
  emphTcUs = prefs.getUShort("emphtc", EMPH_TC_US_DEFAULT);
  if (emphTcUs < 25 || emphTcUs > 2000) emphTcUs = EMPH_TC_US_DEFAULT;
  // Migration (v78): v76/v77 saved on/off switches "deemph" (input) and
  // "preemph" (output); v75 saved "empmode" 2 for both. Same audio either way.
  // v90: the defaults are no longer flat, so an old saved "off" must be applied
  // as flat explicitly. A board with none of these keys gets the v90 defaults.
  if (!prefs.isKey("audioin")) {
    if (prefs.isKey("deemph")) {
      audioInEmph = prefs.getBool("deemph", false) ? EMPH_DE : EMPH_FLAT;
      audioOutEmph = prefs.getBool("preemph", false) ? EMPH_PRE : EMPH_FLAT;
    } else if (prefs.isKey("empmode")) {
      if (prefs.getUChar("empmode", 1) == 2) {
        audioInEmph = EMPH_DE;
        audioOutEmph = EMPH_PRE;
        rxHpfEnabled = txLpfEnabled = true;
      } else {
        audioInEmph = audioOutEmph = EMPH_FLAT;
      }
    }
  }
  audioCodecMode = prefs.getUChar("vocoder", AUDIO_CODEC_DEFAULT);
  opusBitrate = prefs.getUInt("opusbr", OPUS_BITRATE_GOOD);
  opusFrameMs = prefs.getUChar("opusframe", 20) == 10 ? 10 : 20; // v85
  opusFec = prefs.getBool("opusfec", true);
  adaptiveCodecEnabled = prefs.getBool("adaptive", ADAPTIVE_CODEC_DEFAULT);
  txAudioLevel = prefs.getUChar("txlevel", AUDIO_LEVEL_DEFAULT);
  scopeGainIn = prefs.getUChar("scopegin", SCOPE_GAIN_DEFAULT);
  scopeGainOut = prefs.getUChar("scopegout", SCOPE_GAIN_DEFAULT);
  audioUdpPort = prefs.getUShort("audioport", AUDIO_DEFAULT_UDP_PORT);
  heartbeatUdpPort = prefs.getUShort("hbport", HEARTBEAT_DEFAULT_UDP_PORT);
  gpioUdpPort = prefs.getUShort("gpioport", GPIO_DEFAULT_UDP_PORT);
  dcnBaud = prefs.getUInt("dcnbaud", DCN_DEFAULT_BAUD);
  dcnSelfAddr = prefs.getUChar("dcnaddr", 0);
  jbMode = prefs.getUChar("jitter", 0); // v84
  if (jbMode != 0 && (jbMode < JB_TARGET_FIXED_MIN || jbMode > JB_TARGET_MAX)) jbMode = 0;
  jbTarget = jbMode ? jbMode : JB_TARGET_AUTO_MIN;
  if (dcnSelfAddr > 99) dcnSelfAddr = 0;
  rs485HwDir = prefs.getBool("rs485hw", false);
  // v87: low idle traffic and serial channel 2
  // v97: //lowtraffic,on is the default (a board that has the rates saved keeps them)
  gpioRefreshMs = prefs.getUInt("gpiorefresh", GPIO_REFRESH_LOW_MS);
  if (gpioRefreshMs < 150 || gpioRefreshMs > 60000) gpioRefreshMs = GPIO_REFRESH_LOW_MS;
  audioKaMs = prefs.getUInt("audioka", AUDIO_KA_LOW_MS);
  if (audioKaMs < 1000 || audioKaMs > 60000) audioKaMs = AUDIO_KA_LOW_MS;
  dcnKaSec = prefs.getUChar("dcnka", DCN_KA_LOW_S);
  if (dcnKaSec < 5) dcnKaSec = DCN_KA_LOW_S;
  uartsExplicit = prefs.isKey("uarts");   // v88: if not, a board with the I/O expander gets 2
  uartCount = prefs.getUChar("uarts", 1) == 2 ? 2 : 1;
  uartRoute = prefs.getUChar("uartroute", 1) == 2 ? 2 : 1;
  ser2Enabled = prefs.getBool("s2en", false);
  ser2Port = prefs.getUShort("s2port", SER2_DEFAULT_PORT);
  ser2Baud = prefs.getUInt("s2baud", SER2_DEFAULT_BAUD);
  dacPrimeFrames = prefs.getUChar("dacprime", DAC_PRIME_DEFAULT);
  if (dacPrimeFrames < DAC_PRIME_MIN || dacPrimeFrames > DAC_PRIME_MAX) dacPrimeFrames = DAC_PRIME_DEFAULT;
  corOutputTailHangMs = prefs.getUInt("pttdelay", COR_OUTPUT_TAIL_HANG_DEFAULT_MS);
  remoteAudioTimeoutMs = prefs.getUInt("audiotimeout", REMOTE_AUDIO_TIMEOUT_DEFAULT_MS);
  heartbeatSendIntervalMs = prefs.getUInt("hbinterval", HEARTBEAT_SEND_INTERVAL_DEFAULT_MS);
  heartbeatTimeoutMs = prefs.getUInt("hbtimeout", HEARTBEAT_TIMEOUT_DEFAULT_MS);
  dcnReconnectIntervalMs = prefs.getUInt("reconnectint", DCN_RECONNECT_INTERVAL_DEFAULT_MS);
  unkeyToneFreqHz = prefs.getFloat("uktonefreq", UNKEY_TONE_DEFAULT_FREQ_HZ);
  unkeyToneDurationMs = prefs.getUInt("uktonedur", UNKEY_TONE_DEFAULT_DURATION_MS);
  unkeyToneLevel = prefs.getUChar("uktonelvl", UNKEY_TONE_DEFAULT_LEVEL);
  unkeyPreDelayMs = prefs.getUInt("ukpredelay", UNKEY_PRE_DELAY_DEFAULT_MS);
  unkeyPostDelayMs = prefs.getUInt("ukpostdelay", UNKEY_POST_DELAY_DEFAULT_MS);
  unkeyBeepCount = prefs.getUChar("ukbeepcount", UNKEY_BEEP_COUNT_DEFAULT);
  unkeyBeepGapMs = prefs.getUInt("ukbeepgap", UNKEY_BEEP_GAP_DEFAULT_MS);
  String macStr = prefs.getString("macoverride", "");
  useDhcp = prefs.getBool("dhcp", false); // v70: factory default static
  String staticIpStr = prefs.getString("staticip", "");
  String netmaskStr = prefs.getString("netmask", "");
  String gatewayStr = prefs.getString("gateway", "");
  prefs.end();

  // v90: failover -- site #1 is what //remoteip and //setpassword set
  foSiteText[0] = ipStr;
  foPass[0] = dcnPassword;
  foActive = 0;
  foPortOfs = 0;
  secDeriveKeys();   // v91: link keys (PBKDF2, ~0.1 s each)
  secEpochNext = (uint16_t)esp_random();
  for (int i = 0; i < 2; i++) {
    IPAddress a;
    foSiteIp[i] = a.fromString(foSiteText[i]) ? a : IPAddress(0, 0, 0, 0);
  }
  if (ipStr.length() > 0) {
    IPAddress parsed;
    if (parsed.fromString(ipStr)) {
      peerIP = parsed;
      peerHost = "";
    } else {
      peerHost = ipStr; // a hostname -- resolved once the network is up
      peerIP = IPAddress(0, 0, 0, 0);
    }
  }
  {
    prefs.begin("roip", true);
    String dnsStr = prefs.getString("dnsserver", "");
    prefs.end();
    IPAddress d;
    if (dnsStr.length() > 0 && d.fromString(dnsStr)) staticDns = d;
  }

  if (macStr.length() > 0 && parseMacString(macStr, macAddress)) {
    macIsOverridden = true;
  } else {
    deriveDefaultMac(macAddress);
    macIsOverridden = false;
  }

  IPAddress parsedTmp;
  if (staticIpStr.length() > 0 && parsedTmp.fromString(staticIpStr)) staticIP = parsedTmp;
  if (netmaskStr.length() > 0 && parsedTmp.fromString(netmaskStr)) staticNetmask = parsedTmp;
  if (gatewayStr.length() > 0 && parsedTmp.fromString(gatewayStr)) staticGateway = parsedTmp;
}

void saveDcnPassword(const String &pw) {
  prefs.begin("roip", false);  // read-write open
  prefs.putString("dcnpass", pw);
  prefs.end();
  // v90: this is site #1's password; it's the one in use unless failover has
  // moved to site #2 (whose password is //setpassword2, or this one if unset).
  foPass[0] = pw;
  if (foActive == 0 || foPass[1].length() == 0) dcnPassword = pw;
  secDeriveKeys();   // v91
}

// v90: site #1's address was just typed in -- go back to site #1 if we were on #2.
void foSite1Changed(const String &text, IPAddress ip) {
  foSiteText[0] = text;
  foSiteIp[0] = ip;
  if (foActive != 0) {
    foApplySite(0, "site #1 address changed", nullptr);   // drops the link to site #2
    return;
  }
  foTries = 0;
  foSiteSinceMs = millis();
  foTargetHbMs = 0;
  foSiteConnected = false;
}


void saveDcnRemoteIp(const IPAddress &ip) {
  peerLearned = false; // v84: an address typed in replaces a learned one
  prefs.begin("roip", false);
  prefs.putString("remoteip", ip.toString());
  prefs.end();
  peerIP = ip;
  peerHost = "";
  foSite1Changed(ip.toString(), ip); // v90
  dcnDialSoon(); // v73: new address -- forget the old backoff
}

void saveDcnRemoteHost(const String &host) {
  peerLearned = false; // v84
  prefs.begin("roip", false);
  prefs.putString("remoteip", host);
  prefs.end();
  peerHost = host;
  peerIP = IPAddress(0, 0, 0, 0);
  dnsEverResolved = false;
  dnsResolveNow = true;
  foSite1Changed(host, IPAddress(0, 0, 0, 0)); // v90
  dcnDialSoon(); // v73: new address -- forget the old backoff
}

// v90: failover settings
void saveRemoteSite2(const String &text) {
  prefs.begin("roip", false);
  prefs.putString("remoteip2", text);
  prefs.end();
  foSiteText[1] = text;
  IPAddress a;
  foSiteIp[1] = a.fromString(text) ? a : IPAddress(0, 0, 0, 0);
  if (foActive == 1) {
    if (text.length() == 0) foApplySite(0, "site #2 was cleared", nullptr);
    else foApplySite(1, "site #2 address changed", nullptr);
  }
}

void saveDcnPassword2(const String &pw) {
  prefs.begin("roip", false);
  prefs.putString("dcnpass2", pw);
  prefs.end();
  foPass[1] = pw;
  if (foActive == 1) dcnPassword = foSitePass(1);
  secDeriveKeys();   // v91
}

void saveFailoverEnabled(bool on) {
  prefs.begin("roip", false);
  prefs.putBool("failover", on);
  prefs.end();
  foEnabled = on;
  if (!on && foActive == 1) foApplySite(0, "failover turned off", nullptr);
}

void saveFailoverTries(uint8_t n) {
  prefs.begin("roip", false);
  prefs.putUChar("fotries", n);
  prefs.end();
  foTriesPerSite = n;
}

void saveDnsServer(const IPAddress &ip) {
  prefs.begin("roip", false);
  prefs.putString("dnsserver", (ip == IPAddress(0, 0, 0, 0)) ? String("") : ip.toString());
  prefs.end();
  staticDns = ip;
  if (ip != IPAddress(0, 0, 0, 0)) Ethernet.setDnsServerIP(ip);
  else if (!dhcpLeaseActive) Ethernet.setDnsServerIP(staticGateway);
  // (back to automatic with a DHCP lease: the DHCP-supplied server returns at the next reboot)
}

// Accepts "parc1.mywire.org", "http://parc1.mywire.org/", "https://host:443/x"
// and returns just the hostname (lowercase), or "" if it isn't a plausible one.
String extractHostname(String in) {
  in.trim();
  in.toLowerCase();
  int scheme = in.indexOf("://");
  if (scheme >= 0) in = in.substring(scheme + 3);
  int cut = in.indexOf('/');
  if (cut >= 0) in = in.substring(0, cut);
  cut = in.indexOf(':');
  if (cut >= 0) in = in.substring(0, cut);
  if (in.length() == 0 || in.length() > 100 || in.indexOf('.') < 0) return "";
  bool hasLetter = false;
  for (unsigned int i = 0; i < in.length(); i++) {
    char c = in.charAt(i);
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) return "";
    if (c >= 'a' && c <= 'z') hasLetter = true;
  }
  // v70: all digits and dots means a mistyped IP (e.g. 10.0.0.300), not a
  // hostname -- callers have already tried it as an IP address.
  if (!hasLetter) return "";
  return in;
}

// One DNS lookup of peerHost. BLOCKS while waiting for the answer:
// normally a few tens of ms, worst case ~3 x DNS_TIMEOUT_MS when the DNS
// server doesn't answer (the library tries up to 3 times) -- which is why
// serviceDnsResolve() only calls it when audio is idle or the peer is
// already unreachable. Returns true on success; logs any address change.
const uint16_t DNS_TIMEOUT_MS = 600;

bool resolvePeerHost(bool toConsole) {
  if (peerHost.length() == 0) return true;
  lastDnsAttemptMs = millis();
  if (!ethernetLinkOk()) {
    if (toConsole) Con.println(F("DNS: no Ethernet link -- will look it up once the link is up."));
    return false;
  }
  DNSClient dns;
  dns.begin(Ethernet.dnsServerIP());
  IPAddress result;
  int rc = dns.getHostByName(peerHost.c_str(), result, DNS_TIMEOUT_MS);
  if (rc != 1 || result == IPAddress(0, 0, 0, 0)) {
    faultLogAdd(FAULT_DNS_FAIL, (uint32_t)(rc < 0 ? -rc : rc), nullptr);
    if (toConsole) {
      Con.print(F("DNS: lookup of "));
      Con.print(peerHost);
      Con.print(F(" failed (code "));
      Con.print(rc);
      Con.print(F(", DNS server "));
      Con.print(Ethernet.dnsServerIP());
      Con.println(F(") -- will retry."));
    } else {
      Log.print(F("DNS: lookup of "));
      Log.print(peerHost);
      Log.print(F(" failed (code "));
      Log.print(rc);
      Log.println(F(")"));
    }
    return false;
  }
  lastDnsSuccessMs = millis();
  dnsEverResolved = true;
  if (peerHost == foSiteText[foActive]) foSiteIp[foActive] = result; // v90: failover
  if (peerLearned) {
    // v84: the address was learned from the remote itself. Keep it while DNS
    // still gives the old (stale) answer; a new DNS answer takes over again.
    if (result == peerLearnedFrom || result == peerIP) return true;
    peerLearned = false;
  }
  if (result != peerIP) {
    IPAddress old = peerIP;
    peerIP = result;
    faultLogAdd(FAULT_PEER_ADDR, (uint32_t)result, nullptr);
    if (toConsole) {
      Con.print(F("DNS: "));
      Con.print(peerHost);
      Con.print(F(" -> "));
      Con.println(peerIP);
    } else {
      Log.print(F("DNS: "));
      Log.print(peerHost);
      Log.print(F(" changed "));
      Log.print(old);
      Log.print(F(" -> "));
      Log.println(peerIP);
    }
    // The DCN TCP link (if any) points at the old address -- drop it so
    // serviceDcnConnection() dials the new one. Audio, heartbeat and GPIO
    // already use peerIP for every send.
    if (old != IPAddress(0, 0, 0, 0) && (dcnClient.connected() || dcnClient)) {
      dcnClient.stop();
      resetDcnAuthState();
    }
    dcnDialSoon(); // v73: the peer moved -- dial the new address right away
  } else if (toConsole) {
    Con.print(F("DNS: "));
    Con.print(peerHost);
    Con.print(F(" -> "));
    Con.print(peerIP);
    Con.println(F(" (unchanged)"));
  }
  return true;
}

// When to look the hostname up (each lookup briefly blocks loop()):
//   - right away after //remoteip or //connect
//   - until the first success: every DNS_RETRY_MS
//   - peer heartbeat lost (its IP may have just changed): every DNS_PEER_LOST_MS
//   - otherwise every DNS_REFRESH_MS, but only while audio is idle
const unsigned long DNS_RETRY_MS = 10000;
const unsigned long DNS_PEER_LOST_MS = 30000;
const unsigned long DNS_REFRESH_MS = 300000;

void serviceDnsResolve() {
  if (peerHost.length() == 0) return;
  if (!ethernetLinkOk()) return;
  if (consoleSetupActive()) return; // v73: a failing lookup blocks; keep //setup responsive
  if (!netSendAllowed()) return;    // v74: gateway not answering -- the lookup would only block
  unsigned long now = millis();
  bool due = false;
  if (dnsResolveNow) {
    due = true;
  } else if (!dnsEverResolved) {
    due = (now - lastDnsAttemptMs >= DNS_RETRY_MS) || lastDnsAttemptMs == 0;
  } else if (!isLinkAlive() && (now - lastDnsSuccessMs) > DNS_PEER_LOST_MS) {
    due = (now - lastDnsAttemptMs >= DNS_PEER_LOST_MS);
  } else if (now - lastDnsSuccessMs >= DNS_REFRESH_MS && !audioPathBusy()) {
    due = (now - lastDnsAttemptMs >= DNS_RETRY_MS);
  }
  if (!due) return;
  dnsResolveNow = false;
  resolvePeerHost(false);
}

void saveDcnRemotePort(uint16_t port) {
  prefs.begin("roip", false);
  prefs.putUShort("remoteport", port);
  prefs.end();
  dcnRemotePort = port;
}

void saveDcnLocalPort(uint16_t port) {
  prefs.begin("roip", false);
  prefs.putUShort("localport", port);
  prefs.end();
  dcnLocalPort = port;
  // Rebind the listening socket to the new port immediately.
  startDcnServer(dcnLocalPort);
}

void saveRxAudioLevel(uint8_t level) {
  prefs.begin("roip", false);
  prefs.putUChar("rxlevel", level);
  prefs.end();
  rxAudioLevel = level;
  applyAudioLevels();
}

void saveMicInputLevel(uint8_t db) {
  prefs.begin("roip", false);
  prefs.putUChar("miclevel", db);
  prefs.end();
  micInputLevelDb = db;
  applyMicInputLevel();
}

void saveFilterSettings() {
  prefs.begin("roip", false);
  prefs.putUChar("audioin", audioInEmph);
  prefs.putUChar("audioout", audioOutEmph);
  prefs.putBool("rxhpf", rxHpfEnabled);
  prefs.putBool("plfilter", plFilterEnabled);   // v90
  prefs.putBool("plfout", plFilterOutEnabled);  // v100
  prefs.putBool("idlemute", idleMuteEnabled);   // v98
  prefs.putUInt("idlemutems", (uint32_t)idleMuteHangMs);
  prefs.putBool("txlpf", txLpfEnabled);
  prefs.putUShort("emphtc", emphTcUs);
  prefs.end();
  afDesignAll(); // recompute and clear filter state (a short click at most, if audio is flowing)
}

void saveAudioCodecMode(uint8_t mode) {
#ifndef ROIP_HAVE_OPUS
  if (mode == AUDIO_PKT_OPUS) {
    Log.println(F("Opus isn't built into this firmware image (ROIP_HAVE_OPUS not defined) —"));
    Log.println(F("staying on the current codec rather than sending audio nothing can decode."));
    return;
  }
#endif
  prefs.begin("roip", false);
  prefs.putUChar("vocoder", mode);
  prefs.end();
  audioCodecMode = mode;
}

void saveOpusBitrate(uint32_t bps) {
  prefs.begin("roip", false);
  prefs.putUInt("opusbr", bps);
  prefs.end();
  opusBitrate = bps;
  applyOpusBitrate();
}

void saveAdaptiveCodec(bool enabled) {
  prefs.begin("roip", false);
  prefs.putBool("adaptive", enabled);
  prefs.end();
  adaptiveCodecEnabled = enabled;
  if (!enabled) {
    // Leaving adaptive mode — reset to the top tier rather than leave
    // bitrate wherever the last automatic step happened to land it.
    applyTier(TIER_GOOD);
    adaptiveDownStreak = 0;
    adaptiveUpStreak = 0;
  }
}

void saveScopeGains(uint8_t gIn, uint8_t gOut) {
  prefs.begin("roip", false);
  prefs.putUChar("scopegin", gIn);
  prefs.putUChar("scopegout", gOut);
  prefs.end();
  scopeGainIn = gIn;
  scopeGainOut = gOut;
}

void saveTxAudioLevel(uint8_t level) {
  prefs.begin("roip", false);
  prefs.putUChar("txlevel", level);
  prefs.end();
  txAudioLevel = level;
  applyAudioLevels();
}

void saveAudioUdpPort(uint16_t port) {
  prefs.begin("roip", false);
  prefs.putUShort("audioport", port);
  prefs.end();
  audioUdpPort = port;
  // Re-bind immediately. NOTE: unlike EthernetServer, EthernetUDP's
  // begin() does accept a port argument directly in this library
  // version — confirmed against the same Ethernet 2.0.2 that rejected
  // EthernetServer::begin(port), so this one's on firmer ground, but
  // still worth watching the first time you test it.
  audioUdp.begin(audioUdpPort);
}

void saveHeartbeatUdpPort(uint16_t port) {
  prefs.begin("roip", false);
  prefs.putUShort("hbport", port);
  prefs.end();
  heartbeatUdpPort = port;
  heartbeatUdp.begin(heartbeatUdpPort);
}

void saveGpioUdpPort(uint16_t port) {
  prefs.begin("roip", false);
  prefs.putUShort("gpioport", port);
  prefs.end();
  gpioUdpPort = port;
  gpioUdp.begin(gpioUdpPort);
}

void saveDcnBaud(uint32_t baud) {
  prefs.begin("roip", false);
  prefs.putUInt("dcnbaud", baud);
  prefs.end();
  dcnBaud = baud;
  // Re-initializing a HardwareSerial that's already running is standard
  // practice (reconfigures in place) — lower-risk than the EthernetServer
  // situation since there's no "already bound, can't rebind" constraint here.
  // v74: in hardware RS-485 mode, change only the baud rate so the RTS
  // pin and half-duplex mode stay as configured at boot.
  applyUartBauds();
}

// v87: puts each UART on the baud of the channel it serves now.
void applyUartBauds() {
  if (rs485HwActive) DcnSerial.updateBaudRate(uart1Baud());
  else DcnSerial.begin(uart1Baud(), SERIAL_8N1, PIN_DCN_IN, PIN_DCN_OUT);
  if (uartCount >= 2) Ser2Serial.updateBaudRate(ser2Baud);
}

void saveLowTraffic(uint32_t gpioMs, uint32_t kaMs, uint8_t kaSec) {
  prefs.begin("roip", false);
  prefs.putUInt("gpiorefresh", gpioMs);
  prefs.putUInt("audioka", kaMs);
  prefs.putUChar("dcnka", kaSec);
  prefs.end();
  gpioRefreshMs = gpioMs;
  audioKaMs = kaMs;
  dcnKaSec = kaSec;
  if (dcnClient.connected()) dcnEnableKeepalive();
  if (ser2Client.connected()) tcpEnableKeepalive(ser2Client);
}

void saveSerial2(bool en, uint16_t port, uint32_t baud) {
  prefs.begin("roip", false);
  prefs.putBool("s2en", en);
  prefs.putUShort("s2port", port);
  prefs.putUInt("s2baud", baud);
  prefs.end();
  bool portChanged = port != ser2Port;
  ser2Enabled = en;
  ser2Port = port;
  ser2Baud = baud;
  applyUartBauds();
  if (portChanged && (ser2Up || ser2Client.connected())) ser2Close("port changed");
  ser2DialNow = true;
}

bool saveUartLayout(uint8_t count, uint8_t route) {
  prefs.begin("roip", false);
  prefs.putUChar("uarts", count);
  prefs.putUChar("uartroute", route);
  prefs.end();
  bool reboot = count != uartCount;
  if (!reboot) {          // the route can change now
    uartRoute = route;
    applyUartBauds();
    dcnParserReset(DCN_DIR_BUS);
  }
  return reboot;
}

void saveRs485HwDir(bool on) {
  prefs.begin("roip", false);
  prefs.putBool("rs485hw", on);
  prefs.end();
  rs485HwDir = on;
}

void saveDacPrimeFrames(uint8_t frames) {
  prefs.begin("roip", false);
  prefs.putUChar("dacprime", frames);
  prefs.end();
  if (i2sPlayoutPrimed) {
    // Playout already running: change the queued amount live (applied by
    // serviceJitterPlayout()). Otherwise the next prime simply uses the new value.
    int adj = dacPrimeAdjust + (int)frames - (int)dacPrimeFrames;
    if (adj > DAC_PRIME_MAX) adj = DAC_PRIME_MAX;
    if (adj < -DAC_PRIME_MAX) adj = -DAC_PRIME_MAX;
    dacPrimeAdjust = (int8_t)adj;
  }
  dacPrimeFrames = frames;
}

void saveCorOutputTailHangMs(uint32_t ms) {
  prefs.begin("roip", false);
  prefs.putUInt("pttdelay", ms);
  prefs.end();
  corOutputTailHangMs = ms;
}

void saveRemoteAudioTimeoutMs(uint32_t ms) {
  prefs.begin("roip", false);
  prefs.putUInt("audiotimeout", ms);
  prefs.end();
  remoteAudioTimeoutMs = ms;
}

void saveHeartbeatSendIntervalMs(uint32_t ms) {
  prefs.begin("roip", false);
  prefs.putUInt("hbinterval", ms);
  prefs.end();
  heartbeatSendIntervalMs = ms;
}

void saveHeartbeatTimeoutMs(uint32_t ms) {
  prefs.begin("roip", false);
  prefs.putUInt("hbtimeout", ms);
  prefs.end();
  heartbeatTimeoutMs = ms;
}

void saveDcnReconnectIntervalMs(uint32_t ms) {
  prefs.begin("roip", false);
  prefs.putUInt("reconnectint", ms);
  prefs.end();
  dcnReconnectIntervalMs = ms;
}

void saveUnkeyTone(float freqHz, uint32_t durationMs, uint8_t level) {
  prefs.begin("roip", false);
  prefs.putFloat("uktonefreq", freqHz);
  prefs.putUInt("uktonedur", durationMs);
  prefs.putUChar("uktonelvl", level);
  prefs.end();
  unkeyToneFreqHz = freqHz;
  unkeyToneDurationMs = durationMs;
  unkeyToneLevel = level;
}

void saveUnkeyPreDelayMs(uint32_t ms) {
  prefs.begin("roip", false);
  prefs.putUInt("ukpredelay", ms);
  prefs.end();
  unkeyPreDelayMs = ms;
}

void saveUnkeyPostDelayMs(uint32_t ms) {
  prefs.begin("roip", false);
  prefs.putUInt("ukpostdelay", ms);
  prefs.end();
  unkeyPostDelayMs = ms;
}

void saveUnkeyBeepCount(uint8_t count) {
  prefs.begin("roip", false);
  prefs.putUChar("ukbeepcount", count);
  prefs.end();
  unkeyBeepCount = count;
}

void saveUnkeyBeepGapMs(uint32_t ms) {
  prefs.begin("roip", false);
  prefs.putUInt("ukbeepgap", ms);
  prefs.end();
  unkeyBeepGapMs = ms;
}

void saveMacOverride(const String &macStr) {
  // Empty string clears the override (back to chip-derived default).
  prefs.begin("roip", false);
  prefs.putString("macoverride", macStr);
  prefs.end();
  // Deliberately not hot-applying — see comment at macAddress declaration.
}

void saveUseDhcp(bool enabled) {
  prefs.begin("roip", false);
  prefs.putBool("dhcp", enabled);
  prefs.end();
  useDhcp = enabled;
}

void saveStaticIp(const IPAddress &ip) {
  prefs.begin("roip", false);
  prefs.putString("staticip", ip.toString());
  prefs.end();
  staticIP = ip;
}

void saveStaticNetmask(const IPAddress &mask) {
  prefs.begin("roip", false);
  prefs.putString("netmask", mask.toString());
  prefs.end();
  staticNetmask = mask;
}

void saveStaticGateway(const IPAddress &gw) {
  prefs.begin("roip", false);
  prefs.putString("gateway", gw.toString());
  prefs.end();
  staticGateway = gw;
}

const char* CONSOLE_PROMPT = "> ";
// Serial, not Log -- always shown, even with //console,off
void printPrompt() {
  Con.print(CONSOLE_PROMPT);
}
bool consoleLastWasCR = false; // swallow the LF of a CR+LF pair so it doesn't count as a second Enter

// Command history (v68): the last CONSOLE_HISTORY_SIZE commands entered,
// recalled with Up/Down arrow like a shell. Consecutive repeats are stored
// once. //setpassword lines are never stored, so a password can't be
// recalled onto the screen later. RAM only -- cleared by a reboot.
const int CONSOLE_HISTORY_SIZE = 50;
String consoleHistory[CONSOLE_HISTORY_SIZE];
int consoleHistoryCount = 0;   // entries stored (<= CONSOLE_HISTORY_SIZE)
int consoleHistoryNext = 0;    // ring slot the next entry goes in
int consoleHistoryPos = -1;    // while browsing: how many steps back (0 = newest); -1 = not browsing
String consoleDraft = "";      // what was typed before browsing started, restored by Down past newest
int consoleEscState = 0; // 0=idle, 1=saw ESC (0x1B), 2=saw ESC '[' -- tracks an in-progress ANSI
                          // arrow-key escape sequence (ESC [ A/B/C/D) across possibly-separate
                          // Serial.read() calls, since the 3 bytes aren't guaranteed to all be
                          // available in the same pass through the while loop below

void consoleHistoryAdd(const String &cmd) {
  String probe = cmd;
  probe.trim();
  probe.toLowerCase();
  if (probe.startsWith("//setpassword")) return; // never keep a password in history
  if (consoleHistoryCount > 0) {
    const String &newest = consoleHistory[(consoleHistoryNext + CONSOLE_HISTORY_SIZE - 1) % CONSOLE_HISTORY_SIZE];
    if (newest == cmd) return; // same as last time -- store once
  }
  consoleHistory[consoleHistoryNext] = cmd;
  consoleHistoryNext = (consoleHistoryNext + 1) % CONSOLE_HISTORY_SIZE;
  if (consoleHistoryCount < CONSOLE_HISTORY_SIZE) consoleHistoryCount++;
}

// stepsBack 0 = newest entry
const String &consoleHistoryAt(int stepsBack) {
  return consoleHistory[(consoleHistoryNext + CONSOLE_HISTORY_SIZE - 1 - stepsBack) % CONSOLE_HISTORY_SIZE];
}

// Replaces what's on the current line with `text`. We erase on the user's
// behalf ("\b \b" per character) and echo the new text ourselves, since
// the terminal's local echo only covers characters the user actually typed.
// v70: consolePrompt() saves the cursor position (ESC 7) just before it
// draws a prompt. A redraw restores it (ESC 8), erases to the end of the
// screen (ESC [ J, which also clears a line that wrapped), then draws the
// prompt and the buffer again. It doesn't matter where the terminal's local
// echo of an arrow key moved the cursor in the meantime -- including at the
// top or bottom edge of the window, where a relative move would be wrong.
void consoleRedrawLine() {
  Con.print(F("\x1B" "8" "\x1B[J"));
  consolePrompt();
  Con.print(consoleLineBuf);
}

// Sets the line buffer only; the arrow-key handler redraws once afterward.
void consoleReplaceLine(const String &text) {
  consoleLineBuf = text;
}

void consoleHistoryUp() {
  if (consoleHistoryCount == 0) return;
  if (consoleHistoryPos < 0) {
    consoleDraft = consoleLineBuf; // keep the half-typed line to come back to
    consoleHistoryPos = 0;
  } else if (consoleHistoryPos < consoleHistoryCount - 1) {
    consoleHistoryPos++;
  } else {
    return; // already at the oldest
  }
  consoleReplaceLine(consoleHistoryAt(consoleHistoryPos));
}

void consoleHistoryDown() {
  if (consoleHistoryPos < 0) return; // not browsing
  if (consoleHistoryPos > 0) {
    consoleHistoryPos--;
    consoleReplaceLine(consoleHistoryAt(consoleHistoryPos));
  } else {
    consoleHistoryPos = -1; // past the newest: back to what was being typed
    consoleReplaceLine(consoleDraft);
  }
}

void printConsoleHistory() {
  Con.print(F("--- Command history: "));
  Con.print(consoleHistoryCount);
  Con.println(F(" command(s), oldest first (Up/Down arrows recall them) ---"));
  for (int i = consoleHistoryCount - 1; i >= 0; i--) {
    Con.print(F("  "));
    Con.println(consoleHistoryAt(i));
  }
}

// ============================================================================
// GUIDED SETUP (v70) -- //setup asks the basic link questions one at a
// time. The default shown in parentheses is always the value currently
// stored, so pressing Enter keeps it. Nothing is written until the summary
// is confirmed; //cancel at any prompt quits without changing anything.
// Answers are applied through the same save functions the individual
// commands use (//dhcp, //staticip, //netmask, //gateway, //remoteip,
// //setpassword).
// Steps are plain ints, not an enum, so no function signature needs a
// custom type (see the Arduino prototype-hoisting notes near the top).
// ============================================================================
#define SETUP_NONE      0
#define SETUP_MODE      1
#define SETUP_STATICIP  2
#define SETUP_NETMASK   3
#define SETUP_GATEWAY   4
#define SETUP_REMOTE    5
#define SETUP_PASSWORD  6
#define SETUP_AUDIOIN   7   // v83
#define SETUP_AUDIOOUT  8   // v83
#define SETUP_CODEC     9   // v83
#define SETUP_OPUSBR    10  // v83
#define SETUP_SAVE      11
#define SETUP_REBOOT    12
#define SETUP_AUDIOPORT 13  // v96: the port block, asked after the remote address
#define SETUP_HBPORT    14
#define SETUP_GPIOPORT  15
#define SETUP_RPORT     16
#define SETUP_LPORT     17
#define SETUP_SER2PORT  18

int setupStep = SETUP_NONE;
// (function, not a direct read: serviceDnsResolve() sits earlier in the
// file than this global, and functions are hoisted where globals aren't)
bool consoleSetupActive() { return setupStep != SETUP_NONE; }
bool setupUseDhcp = false;
IPAddress setupStaticIp;
IPAddress setupNetmask;
IPAddress setupGateway;
String setupRemote = "";     // IP as text, or a hostname; "" = none set
String setupPassword = "";
bool setupSavedConsoleOutput = false;
uint8_t setupAudioIn = 0;    // v83: EMPH_* for each path, codec, Opus rate
uint8_t setupAudioOut = 0;
uint8_t setupCodecSel = 0;
uint32_t setupOpusBr = 64000;
uint16_t setupAudioPort = 0;  // v96: ports (heartbeat, GPIO, DCN remote/local, serial 2)
uint16_t setupHbPort = 0;
uint16_t setupGpioPort = 0;
uint16_t setupRPort = 0;
uint16_t setupLPort = 0;
uint16_t setupSer2Port = 0;

// v96: one port question. Empty keeps `target`; returns false (after saying
// why) when the question should be asked again.
bool setupReadPort(const String &ans, uint16_t &target) {
  if (ans.length() == 0) return true;
  long v = ans.toInt();
  if (v < 1 || v > 65535 || String(v) != ans) {
    Con.println(F("  Please enter a port number from 1 to 65535."));
    return false;
  }
  target = (uint16_t)v;
  return true;
}

void setupPortPrompt(const __FlashStringHelper* q, uint16_t v) {
  Con.print(q);
  Con.print(F(" (Default: "));
  Con.print(v);
  Con.print(F("): "));
}

// v83: shared names for the codec and emphasis choices.
const char* codecNameUpper(uint8_t c) {
  switch (c) {
    case AUDIO_PKT_ULAW:  return "ULAW";
    case AUDIO_PKT_ADPCM: return "ADPCM";
    case AUDIO_PKT_OPUS:  return "OPUS";
    default:              return "PCM";
  }
}

const char* emphNameUpper(uint8_t m) {
  switch (m) {
    case EMPH_PRE: return "PRE";
    case EMPH_DE:  return "DE";
    default:       return "FLAT";
  }
}

String currentRemoteText() {
  if (peerHost.length() > 0) return peerHost;
  if (peerIP != IPAddress(0, 0, 0, 0)) return peerIP.toString();
  return "";
}

// Shows the next setup question, or the normal "> " prompt.
void consolePrompt() {
  Con.print(F("\x1B" "7")); // save cursor position at the prompt -- see consoleRedrawLine()
  switch (setupStep) {
    case SETUP_NONE:
      printPrompt();
      break;
    case SETUP_MODE:
      Con.print(F("Use static IP or DHCP? S/D (Default: "));
      Con.print(setupUseDhcp ? F("DHCP") : F("STATIC"));
      Con.print(F("): "));
      break;
    case SETUP_STATICIP:
      Con.print(F("What is your device's static IP address? (Default: "));
      Con.print(setupStaticIp);
      Con.print(F("): "));
      break;
    case SETUP_NETMASK:
      Con.print(F("Enter the device netmask (Default: "));
      Con.print(setupNetmask);
      Con.print(F("): "));
      break;
    case SETUP_GATEWAY:
      Con.print(F("Enter the network gateway (Default: "));
      Con.print(setupGateway);
      Con.print(F("): "));
      break;
    case SETUP_REMOTE:
      Con.print(F("Enter the remote device WAN address, IP or DNS name ("));
      if (setupRemote.length() > 0) {
        Con.print(F("Default: "));
        Con.print(setupRemote);
      } else {
        Con.print(F("required"));
      }
      Con.print(F("): "));
      break;
    case SETUP_AUDIOPORT:
      Con.println(F("Ports: they must match the hub or the other board (the hub's handoff sheet lists them)."));
      Con.println(F("  Change the audio port and the other defaults follow it (7320 -> 7321, 7322, ...)."));
      setupPortPrompt(F("Audio UDP port"), setupAudioPort);
      break;
    case SETUP_HBPORT:   setupPortPrompt(F("Heartbeat UDP port"), setupHbPort); break;
    case SETUP_GPIOPORT: setupPortPrompt(F("GPIO UDP port"), setupGpioPort); break;
    case SETUP_RPORT:    setupPortPrompt(F("Remote serial (DCN) TCP port"), setupRPort); break;
    case SETUP_LPORT:    setupPortPrompt(F("Local serial (DCN) TCP listen port"), setupLPort); break;
    case SETUP_SER2PORT: setupPortPrompt(F("Serial channel 2 hub TCP port"), setupSer2Port); break;
    case SETUP_PASSWORD:
      // v91: the key is never shown -- Enter keeps it
      Con.print(F("Enter the link key, 12+ characters, the same as the other end (Enter = keep the current one"));
      Con.print(setupPassword == DCN_DEFAULT_PASSWORD ? F(", which is the factory default -- not allowed"): F(""));
      Con.print(F("): "));
      break;
    case SETUP_AUDIOIN:
      Con.println(F("Audio input emphasis: F = flat, D = de-emphasis (input from a radio's discriminator),"));
      Con.print(F("  P = pre-emphasis. F/D/P (Default: "));
      Con.print(emphNameUpper(setupAudioIn));
      Con.print(F("): "));
      break;
    case SETUP_AUDIOOUT:
      Con.println(F("Audio output emphasis: F = flat, P = pre-emphasis (output to a radio's modulator),"));
      Con.print(F("  D = de-emphasis. F/P/D (Default: "));
      Con.print(emphNameUpper(setupAudioOut));
      Con.print(F("): "));
      break;
    case SETUP_CODEC:
      Con.println(F("Codec for the audio this board sends (per direction on the internet):"));
      Con.println(F("  PCM 282 kbps, ULAW 154 kbps, ADPCM 93 kbps, OPUS 33-90 kbps."));
      Con.print(F("  PCM/ULAW/ADPCM/OPUS (Default: "));
      Con.print(codecNameUpper(setupCodecSel));
      Con.print(F("): "));
      break;
    case SETUP_OPUSBR:
      Con.print(F("Opus bitrate, 6000-64000 bps; 16000 is very good voice at ~42 kbps (Default: "));
      Con.print(setupOpusBr);
      Con.print(F("): "));
      break;
    case SETUP_SAVE:
      Con.print(F("Save these settings? Y/N (Default: Y): "));
      break;
    case SETUP_REBOOT:
      Con.print(F("Reboot now so the network settings take effect? Y/N (Default: Y): "));
      break;
  }
}

void setupStart() {
  setupUseDhcp = useDhcp;
  setupStaticIp = staticIP;
  setupNetmask = staticNetmask;
  setupGateway = staticGateway;
  setupRemote = foSiteText[0];
  setupPassword = foPass[0];   // v90: setup edits site #1 (the primary)
  setupAudioIn = audioInEmph;
  setupAudioOut = audioOutEmph;
  setupCodecSel = audioCodecMode;
  setupOpusBr = opusBitrate;
  setupAudioPort = audioUdpPort;   // v96
  setupHbPort = heartbeatUdpPort;
  setupGpioPort = gpioUdpPort;
  setupRPort = dcnRemotePort;
  setupLPort = dcnLocalPort;
  setupSer2Port = ser2Port;
  // Mute background logging so log lines can't land in the middle of a
  // question; restored when setup ends.
  setupSavedConsoleOutput = consoleOutputEnabled;
  consoleOutputEnabled = false;
  Con.println(F("--- Setup ---"));
  Con.println(F("Press Enter to keep the value shown in parentheses."));
  Con.println(F("Type //cancel at any question to quit without changing anything."));
  setupStep = SETUP_MODE;
}

void setupEnd() {
  setupStep = SETUP_NONE;
  setupPassword = ""; // don't leave a copy lying around
  consoleOutputEnabled = setupSavedConsoleOutput;
}

// A netmask must be a run of 1 bits followed by 0 bits (255.255.255.0 yes,
// 255.0.255.0 no).
bool netmaskIsValid(const IPAddress &m) {
  uint32_t v = ((uint32_t)m[0] << 24) | ((uint32_t)m[1] << 16) | ((uint32_t)m[2] << 8) | (uint32_t)m[3];
  if (v == 0) return false;
  uint32_t inv = ~v;
  return (inv & (inv + 1)) == 0;
}

// Empty answer keeps `target`; a valid address replaces it. Returns false
// (after printing why) when the question should be asked again.
bool setupReadAddress(const String &ans, IPAddress &target) {
  if (ans.length() == 0) return true;
  IPAddress parsed;
  if (!parsed.fromString(ans) || parsed == IPAddress(0, 0, 0, 0) || parsed == IPAddress(255, 255, 255, 255)) {
    Con.print(F("  Not a valid IPv4 address: "));
    Con.println(ans);
    return false;
  }
  target = parsed;
  return true;
}

void setupPrintLine(const __FlashStringHelper* label, const String &value, bool changed) {
  Con.print(label);
  Con.print(value);
  Con.println(changed ? F("  (changed)") : F(""));
}

void setupPrintSummary() {
  Con.println(F("--- Setup summary ---"));
  setupPrintLine(F("Addressing:     "), setupUseDhcp ? String("DHCP") : String("STATIC"), setupUseDhcp != useDhcp);
  if (!setupUseDhcp) {
    setupPrintLine(F("Static IP:      "), setupStaticIp.toString(), setupStaticIp != staticIP);
    setupPrintLine(F("Netmask:        "), setupNetmask.toString(), setupNetmask != staticNetmask);
    setupPrintLine(F("Gateway:        "), setupGateway.toString(), setupGateway != staticGateway);
  }
  setupPrintLine(F("Remote site:    "), setupRemote, setupRemote != foSiteText[0]);
  setupPrintLine(F("Audio port:     "), String(setupAudioPort), setupAudioPort != audioUdpPort);   // v96
  setupPrintLine(F("Heartbeat port: "), String(setupHbPort), setupHbPort != heartbeatUdpPort);
  setupPrintLine(F("GPIO port:      "), String(setupGpioPort), setupGpioPort != gpioUdpPort);
  setupPrintLine(F("Remote TCP:     "), String(setupRPort), setupRPort != dcnRemotePort);
  setupPrintLine(F("Local TCP:      "), String(setupLPort), setupLPort != dcnLocalPort);
  setupPrintLine(F("Serial 2 port:  "), String(setupSer2Port), setupSer2Port != ser2Port);
  setupPrintLine(F("Link key:       "), setupPassword != foPass[0] ? String("(new key)") : String("(unchanged)"), setupPassword != foPass[0]);   // v91: never shown
  String ain = String(emphNameUpper(setupAudioIn));
  if (setupAudioIn == EMPH_DE && setupAudioIn != audioInEmph) ain += " + 300 Hz high-pass";
  setupPrintLine(F("Audio input:    "), ain, setupAudioIn != audioInEmph);
  String aout = String(emphNameUpper(setupAudioOut));
  if (setupAudioOut == EMPH_PRE && setupAudioOut != audioOutEmph) aout += " + 3 kHz low-pass";
  setupPrintLine(F("Audio output:   "), aout, setupAudioOut != audioOutEmph);
  setupPrintLine(F("Codec:          "), String(codecNameUpper(setupCodecSel)), setupCodecSel != audioCodecMode);
  if (setupCodecSel == AUDIO_PKT_OPUS)
    setupPrintLine(F("Opus bitrate:   "), String(setupOpusBr), setupOpusBr != opusBitrate);
}

// True when saving would change something that only takes effect at boot.
bool setupNetworkChanged() {
  if (setupUseDhcp != useDhcp) return true;
  if (setupUseDhcp) return false; // static values aren't touched in DHCP mode
  return setupStaticIp != staticIP || setupNetmask != staticNetmask || setupGateway != staticGateway;
}

// v83: audio choices from //setup and the Wi-Fi page. Choosing de-emphasis on
// the input turns on the 300 Hz high-pass (CTCSS), and pre-emphasis on the
// output turns on the 3 kHz low-pass, as recommended; each can be changed
// afterwards with //rxhpf and //txlpf.
void applyAudioChoices(uint8_t ain, uint8_t aout, uint8_t codec, uint32_t obr) {
  if (ain != audioInEmph || aout != audioOutEmph) {
    if (ain == EMPH_DE && audioInEmph != EMPH_DE) rxHpfEnabled = true;
    if (aout == EMPH_PRE && audioOutEmph != EMPH_PRE) txLpfEnabled = true;
    audioInEmph = ain;
    audioOutEmph = aout;
    saveFilterSettings();
  }
  if (codec != audioCodecMode) saveAudioCodecMode(codec);
  if (codec == AUDIO_PKT_OPUS && obr != opusBitrate) {
    if (adaptiveCodecEnabled) saveAdaptiveCodec(false); // a fixed rate was asked for
    saveOpusBitrate(obr);
  }
}

void setupApply() {
  applyAudioChoices(setupAudioIn, setupAudioOut, setupCodecSel, setupOpusBr); // v83
  saveUseDhcp(setupUseDhcp);
  if (!setupUseDhcp) {
    saveStaticIp(setupStaticIp);
    saveStaticNetmask(setupNetmask);
    saveStaticGateway(setupGateway);
  }

  // v96: ports, through the same save functions as the commands (each rebinds)
  bool rportChanged = setupRPort != dcnRemotePort;
  if (setupAudioPort != audioUdpPort) saveAudioUdpPort(setupAudioPort);
  if (setupHbPort != heartbeatUdpPort) saveHeartbeatUdpPort(setupHbPort);
  if (setupGpioPort != gpioUdpPort) saveGpioUdpPort(setupGpioPort);
  if (rportChanged) saveDcnRemotePort(setupRPort);
  if (setupLPort != dcnLocalPort) saveDcnLocalPort(setupLPort);
  if (setupSer2Port != ser2Port) saveSerial2(ser2Enabled, setupSer2Port, ser2Baud);
  if (rportChanged && setupRemote == foSiteText[0] && (dcnClient.connected() || dcnClient)) {
    dcnClient.stop();             // redial on the new port
    resetDcnAuthState();
  }

  if (setupRemote != foSiteText[0]) {
    IPAddress ip;
    if (ip.fromString(setupRemote)) {
      saveDcnRemoteIp(ip);
    } else {
      saveDcnRemoteHost(setupRemote); // looked up by serviceDnsResolve() on the next pass
    }
    // DCN link (if any) points at the old address -- drop it so it redials.
    if (dcnClient.connected() || dcnClient) {
      dcnClient.stop();
      resetDcnAuthState();
    }
  }

  if (setupPassword != foPass[0]) {
    saveDcnPassword(setupPassword);
  }
}

void setupHandleAnswer(const String &raw) {
  String ans = raw;
  ans.trim();                 // case kept as typed -- the password needs it
  String lower = ans;
  lower.toLowerCase();

  if (lower == "//cancel") {
    Con.println(F("Setup cancelled. Nothing was changed."));
    setupEnd();
    return;
  }

  switch (setupStep) {
    case SETUP_MODE:
      if (lower.length() == 0) {
        // keep current
      } else if (lower == "s" || lower == "static") {
        setupUseDhcp = false;
      } else if (lower == "d" || lower == "dhcp") {
        setupUseDhcp = true;
      } else {
        Con.println(F("  Please enter S (static) or D (DHCP)."));
        return;
      }
      setupStep = setupUseDhcp ? SETUP_REMOTE : SETUP_STATICIP;
      return;

    case SETUP_STATICIP:
      if (!setupReadAddress(lower, setupStaticIp)) return;
      setupStep = SETUP_NETMASK;
      return;

    case SETUP_NETMASK: {
      IPAddress m = setupNetmask;
      if (lower.length() > 0) {
        if (!m.fromString(lower) || !netmaskIsValid(m)) {
          Con.print(F("  Not a valid netmask: "));
          Con.println(ans);
          return;
        }
      }
      setupNetmask = m;
      setupStep = SETUP_GATEWAY;
      return;
    }

    case SETUP_GATEWAY: {
      if (!setupReadAddress(lower, setupGateway)) return;
      uint32_t ip = (uint32_t)setupStaticIp, gw = (uint32_t)setupGateway, mk = (uint32_t)setupNetmask;
      if ((ip & mk) != (gw & mk)) {
        Con.println(F("  Note: the gateway is not on the same subnet as the static IP. Accepted anyway;"));
        Con.println(F("  check it if the board can't reach the remote site."));
      }
      setupStep = SETUP_REMOTE;
      return;
    }

    case SETUP_REMOTE:
      if (lower.length() == 0) {
        if (setupRemote.length() == 0) {
          Con.println(F("  A remote address is required -- enter an IP address or DNS name."));
          return;
        }
      } else {
        IPAddress parsed;
        if (parsed.fromString(lower) && parsed != IPAddress(0, 0, 0, 0)) {
          setupRemote = parsed.toString();
        } else {
          String host = extractHostname(lower); // also strips http://, :port, /path
          if (host.length() == 0) {
            Con.print(F("  Not a valid IP address or DNS name: "));
            Con.println(ans);
            return;
          }
          setupRemote = host;
        }
      }
      setupStep = SETUP_AUDIOPORT;   // v96: ports next, then the key
      return;

    case SETUP_AUDIOPORT: {
      uint16_t was = setupAudioPort;
      if (!setupReadPort(lower, setupAudioPort)) return;
      if (setupAudioPort != was && (uint32_t)setupAudioPort + 4 <= 65535) {
        // the rest of the block follows: audio, +1 heartbeat, +2 GPIO, +3 TCP, +4 serial 2
        setupHbPort = setupAudioPort + 1;
        setupGpioPort = setupAudioPort + 2;
        setupRPort = setupAudioPort + 3;
        setupLPort = setupAudioPort + 3;
        setupSer2Port = setupAudioPort + 4;
      }
      setupStep = SETUP_HBPORT;
      return;
    }
    case SETUP_HBPORT:   if (!setupReadPort(lower, setupHbPort)) return;   setupStep = SETUP_GPIOPORT; return;
    case SETUP_GPIOPORT: if (!setupReadPort(lower, setupGpioPort)) return; setupStep = SETUP_RPORT;    return;
    case SETUP_RPORT:    if (!setupReadPort(lower, setupRPort)) return;    setupStep = SETUP_LPORT;    return;
    case SETUP_LPORT:    if (!setupReadPort(lower, setupLPort)) return;    setupStep = SETUP_SER2PORT; return;
    case SETUP_SER2PORT: if (!setupReadPort(lower, setupSer2Port)) return; setupStep = SETUP_PASSWORD; return;

    case SETUP_PASSWORD:
      if (ans.length() > 0 && !secLegacy && ((int)ans.length() < RSL_MIN_PASS_LEN || ans == DCN_DEFAULT_PASSWORD)) {   // v91
        char k[20];
        rsl_genkey(k);
        Con.println(F("A link key needs at least 12 characters (and not the factory default)."));
        Con.print(F("Here's a strong one you could use: "));
        Con.println(k);
        return;   // asks again
      }
      if (ans.length() > 0) setupPassword = ans;
      setupStep = SETUP_AUDIOIN;
      return;

    case SETUP_AUDIOIN:
    case SETUP_AUDIOOUT: {
      uint8_t v;
      if (lower.length() == 0) v = (setupStep == SETUP_AUDIOIN) ? setupAudioIn : setupAudioOut;
      else if (lower == "f" || lower == "flat") v = EMPH_FLAT;
      else if (lower == "d" || lower == "de") v = EMPH_DE;
      else if (lower == "p" || lower == "pre") v = EMPH_PRE;
      else {
        Con.println(F("  Please enter F, D or P."));
        return;
      }
      if (setupStep == SETUP_AUDIOIN) { setupAudioIn = v; setupStep = SETUP_AUDIOOUT; }
      else { setupAudioOut = v; setupStep = SETUP_CODEC; }
      return;
    }

    case SETUP_CODEC:
      if (lower.length() == 0) {
        // keep
      } else if (lower == "pcm") setupCodecSel = AUDIO_PKT_PCM;
      else if (lower == "ulaw" || lower == "u-law") setupCodecSel = AUDIO_PKT_ULAW;
      else if (lower == "adpcm") setupCodecSel = AUDIO_PKT_ADPCM;
      else if (lower == "opus") setupCodecSel = AUDIO_PKT_OPUS;
      else {
        Con.println(F("  Please enter PCM, ULAW, ADPCM or OPUS."));
        return;
      }
      if (setupCodecSel == AUDIO_PKT_OPUS) {
        setupStep = SETUP_OPUSBR;
      } else {
        setupPrintSummary();
        setupStep = SETUP_SAVE;
      }
      return;

    case SETUP_OPUSBR:
      if (lower.length() > 0) {
        long v = lower.toInt();
        if (v < 6000 || v > 64000) {
          Con.println(F("  Please enter a rate from 6000 to 64000."));
          return;
        }
        setupOpusBr = (uint32_t)v;
      }
      setupPrintSummary();
      setupStep = SETUP_SAVE;
      return;

    case SETUP_SAVE:
      if (lower.length() == 0 || lower == "y" || lower == "yes") {
        bool needsReboot = setupNetworkChanged();
        setupApply();
        if (needsReboot) {
          Con.println(F("Settings saved. The address settings take effect after a reboot."));
          setupStep = SETUP_REBOOT;
        } else {
          Con.println(F("Settings saved and in effect now."));
          setupEnd();
        }
      } else if (lower == "n" || lower == "no") {
        Con.println(F("Not saved. Nothing was changed."));
        setupEnd();
      } else {
        Con.println(F("  Please enter Y or N."));
      }
      return;

    case SETUP_REBOOT:
      if (lower.length() == 0 || lower == "y" || lower == "yes") {
        Con.println(F("Rebooting..."));
        delay(200);
        ESP.restart();
      } else if (lower == "n" || lower == "no") {
        Con.println(F("OK. Use //reboot when ready."));
        setupEnd();
      } else {
        Con.println(F("  Please enter Y or N."));
      }
      return;

    default:
      setupEnd();
      return;
  }
}

// v90: prints the next PAGER_LINES lines of pagerBuf. Returns true while
// more remain (the "more" prompt is showing and a key is awaited).
bool pagerShowPage() {
  int lines = 0;
  unsigned int len = pagerBuf.length();
  while (pagerPos < len && lines < PAGER_LINES) {
    int nl = pagerBuf.indexOf('\n', pagerPos);
    unsigned int end = (nl < 0) ? len : (unsigned int)nl + 1;
    Con.print(pagerBuf.substring(pagerPos, end));
    pagerPos = end;
    lines++;
  }
  if (pagerPos < len) {
    Con.print(F("-- more: press any key for the next page, Q to stop --"));
    pagerActive = true;
    return true;
  }
  pagerActive = false;
  pagerBuf = "";
  return false;
}

void pagerStop() {
  pagerActive = false;
  pagerBuf = "";
  pagerPos = 0;
}

void serviceConsole() {
  while (Serial.available()) {
    char c = Serial.read();

    if (consoleEscState == 1) {
      // ESC [ is the normal arrow-key prefix; ESC O is what terminals send
      // in "application cursor" mode. Accept either.
      consoleEscState = (c == '[' || c == 'O') ? 2 : 0;
      continue;
    }
    if (consoleEscState == 2) {
      consoleEscState = 0;
      // v70: the terminal's local echo has ALREADY applied this arrow key
      // to its own screen -- an echoed "ESC [ A" is the terminal's own
      // cursor-up command, which is why the cursor used to jump up a line
      // and history recall drew on the wrong row. consoleRedrawLine() puts
      // the cursor back at the saved prompt position and redraws, which
      // undoes that move whatever it was.
      if (setupStep == SETUP_NONE) {               // no history recall while answering //setup
        if (c == 'A') consoleHistoryUp();          // up arrow: older command
        else if (c == 'B') consoleHistoryDown();   // down arrow: newer command, then back to the draft
      }
      // Left/Right: no mid-line editing, so they just leave the cursor at
      // the end of the line, where the buffer says it is.
      consoleRedrawLine();
      continue;
    }
    if (c == 0x1B) { // ESC -- possible start of an arrow-key escape sequence
      consoleEscState = 1;
      continue;
    }

    if (c == '\n' && consoleLastWasCR) { // second half of CR+LF
      consoleLastWasCR = false;
      continue;
    }
    consoleLastWasCR = (c == '\r');

    // v90: //help is paging -- this key shows the next page (Q or Ctrl-C stops).
    if (pagerActive) {
      Con.print(F("\r\x1B[K"));            // erase the "more" prompt (and the echoed key)
      if (c == 'q' || c == 'Q' || c == 0x03) {
        pagerStop();
        consolePrompt();
      } else if (!pagerShowPage()) {
        consolePrompt();
      }
      continue;
    }

    if (c == '\n' || c == '\r') {
      // v70: start a new line ourselves. The terminal's local echo of Enter
      // is a bare carriage return (cursor back to column 0, same row), so
      // without this the next //setup question -- or a command's reply --
      // printed right over the line just typed.
      Con.print(F("\r\n"));
      if (setupStep != SETUP_NONE) {
        // //setup in progress: every line, including an empty one (keep the
        // default), is an answer. Answers never go into the command history,
        // so the link password can't be recalled with the Up arrow later.
        String answer = consoleLineBuf;
        consoleLineBuf = "";
        setupHandleAnswer(answer);
        consolePrompt();
        continue;
      }
      if (consoleLineBuf.length() > 0) {
        consoleHistoryAdd(consoleLineBuf);
        consoleHistoryPos = -1;
        consoleDraft = "";
        handleConsoleLine(consoleLineBuf);
        consoleLineBuf = "";
      }
      if (!pagerActive) consolePrompt(); // after every Enter, including an empty line (v90: not while //help pages)
    } else if (c == 0x08 || c == 0x7F) { // backspace or DEL
      // No echo sent here -- the terminal already provides local echo
      // (confirmed: normal typed characters are visible even though
      // nothing below ever echoes them), so a backspace keypress is
      // already visually erased by the terminal itself. Sending our own
      // "\b \b" here on top of that was erasing TWO characters per
      // keypress: one from the terminal's local echo, one from ours.
      // Just update the buffer; let the terminal handle the display.
      if (consoleLineBuf.length() > 0) {
        consoleLineBuf.remove(consoleLineBuf.length() - 1);
      }
    } else {
      consoleLineBuf += c;
      if (consoleLineBuf.length() > 96) consoleLineBuf = ""; // guard against runaway garbage input
    }
  }
}

void handleConsoleLine(const String &rawLine) {
  // Case-insensitive commands (v64): the whole line is lowercased before
  // matching, so //NET, //Net and //net all work, as do keyword args like
  // ON/Off, PCM, CONFIRM, AUTO. The ONE exception is the //setpassword
  // argument, which is kept exactly as typed -- the password is a
  // case-sensitive shared secret and must match the peer byte for byte.
  // (MAC hex and IP addresses parse the same in either case.)
  String line = rawLine;
  line.trim();
  line.toLowerCase();
  if (line.startsWith("//setpassword,")) {
    String pw = rawLine;
    pw.trim();
    pw = pw.substring(strlen("//setpassword,"));
    pw.trim();
    if (pw.length() > 0 && !secLegacy && ((int)pw.length() < RSL_MIN_PASS_LEN || pw == DCN_DEFAULT_PASSWORD)) {
      Con.println(F("Refused: a link key needs at least 12 characters (and not the factory default)."));
      Con.println(F("//genkey makes a strong one, e.g. K7QM-4XRA-9PZN-HT3W -- type the same key at the other end."));
      return;
    }
    if (pw.length() == 0) {
      Con.println(F("Refused: empty password"));
      return;
    }
    saveDcnPassword(pw);
    Con.println(F("Link key updated and saved (site #1). The link restarts with it."));
    { char fp[20]; rsl_fingerprint(&secKey[0], fp); Con.print(F("Key fingerprint: ")); Con.println(fp); }
    if (foActive == 0) secRestartLinks("key changed");
    if (foActive == 1 && foPass[1].length() > 0) Con.println(F("(That's site #1's password; site #2, in use now, has its own -- //setpassword2.)"));
    // Deliberately not echoing the password back to the console.
    // Any existing DCN connection is left alone; it'll be
    // re-validated the next time a connection is (re)established.

  // ---- v90: failover ---------------------------------------------------------
  } else if (line.startsWith("//setpassword2,")) {
    String pw = rawLine;
    pw.trim();
    pw = pw.substring(strlen("//setpassword2,"));
    pw.trim();
    if (pw.length() == 0) {
      Con.println(F("Refused: empty password (//setpassword2,same = use site #1's password)"));
      return;
    }
    if (pw != "same" && !secLegacy && ((int)pw.length() < RSL_MIN_PASS_LEN || pw == DCN_DEFAULT_PASSWORD)) {
      Con.println(F("Refused: a link key needs at least 12 characters (and not the factory default). //genkey makes one."));
      return;
    }
    if (pw == "same" || pw == "SAME") {
      saveDcnPassword2("");
      Con.println(F("Site #2 now uses the same password as site #1."));
    } else {
      saveDcnPassword2(pw);
      Con.println(F("Site #2 link key updated and saved."));
      if (foActive == 1) secRestartLinks("site #2 key changed");
    }

  } else if (line == "//setpassword2") {
    Con.println(foPass[1].length() ? F("Site #2 has its own password (not shown).") : F("Site #2 uses site #1's password."));

  } else if (line == "//remoteip2") {
    printFailoverStatus();

  } else if (line.startsWith("//remoteip2,")) {
    String ipStr = line.substring(strlen("//remoteip2,"));
    ipStr.trim();
    if (ipStr == "none" || ipStr == "off" || ipStr == "clear") {
      saveRemoteSite2("");
      Con.println(F("Remote site #2 cleared -- failover has nothing to switch to."));
      return;
    }
    // v91: host:port -- site #2's serial port, when its port block differs
    uint16_t port2 = 0;
    int colon = ipStr.lastIndexOf(':');
    if (colon > 0) {
      long pn = ipStr.substring(colon + 1).toInt();
      if (pn < 1 || pn > 65535) { Con.println(F("Refused: the port after ':' must be 1-65535")); return; }
      port2 = (uint16_t)pn;
      ipStr = ipStr.substring(0, colon);
    }
    IPAddress parsed;
    String text;
    if (parsed.fromString(ipStr)) {
      text = parsed.toString();
    } else {
      text = extractHostname(ipStr);
      if (text.length() == 0) {
        Con.print(F("Refused: not a valid IP address or hostname: "));
        Con.println(ipStr);
        return;
      }
    }
    if (port2 == dcnRemotePort) port2 = 0;
    prefs.begin("roip", false);
    prefs.putUShort("remoteport2", port2);
    prefs.end();
    foSite2Port = port2;
    if (text == foSiteText[0] && port2 == 0) {
      Con.println(F("Refused: that's the same as site #1 (//remoteip)."));
      return;
    }
    saveRemoteSite2(text);
    Con.print(F("Remote site #2 set to "));
    Con.print(text);
    if (foSite2Port) { Con.print(F(", serial port ")); Con.print(foSite2Port); Con.print(F(" (its other ports at the same offsets)")); }
    Con.println();
    if (!foEnabled) Con.println(F("Failover is off -- //failover,on to use it."));
    if (foPass[1].length() == 0) Con.println(F("Site #2 uses site #1's password unless you set one with //setpassword2."));

  } else if (line == "//security" || line == "//encrypt" || line == "//legacy") {   // v91
    printSecurityStatus();

  } else if (line == "//genkey") {   // v91
    char k[20];
    rsl_genkey(k);
    Con.print(F("New key: "));
    Con.println(k);
    Con.println(F("Not saved. Use it with //setpassword,<key> here and the same key at the other end"));
    Con.println(F("(the other box's //setpassword, or the node's key on the hub)."));

  } else if (line.startsWith("//encrypt,")) {   // v91
    String arg = line.substring(strlen("//encrypt,"));
    arg.trim();
    if (arg != "on" && arg != "off") { Con.println(F("Usage: //encrypt,on|off   //encrypt (status)")); return; }
    saveSecEncrypt(arg == "on");
    Con.println(secEncrypt ? F("Encryption requested -- the link restarts at ENCRYPT.")
                           : F("Encryption not requested -- the link restarts at AUTH (or ENCRYPT if the other end asks)."));
    secRestartLinks("//encrypt changed");

  } else if (line.startsWith("//legacy,")) {   // v91
    String arg = line.substring(strlen("//legacy,"));
    arg.trim();
    if (arg != "on" && arg != "off") { Con.println(F("Usage: //legacy,on|off")); return; }
    saveSecLegacy(arg == "on");
    if (secLegacy) {
      Con.println(F("LEGACY mode ON: Rev 90 behaviour -- password line, nothing protected."));
      Con.println(F("Use it only until the other end runs Rev 91 or roip-hub 3.62, then //legacy,off."));
    } else {
      Con.println(F("Legacy mode off: secure links (the other end needs Rev 91 or roip-hub 3.62)."));
    }
    secRestartLinks("//legacy changed");

  } else if (line == "//failover") {
    printFailoverStatus();

  } else if (line.startsWith("//failover,")) {
    String arg = line.substring(strlen("//failover,"));
    arg.trim();
    if (arg == "on" || arg == "off") {
      saveFailoverEnabled(arg == "on");
      printFailoverStatus();
    } else if (arg.startsWith("tries,")) {
      int n = arg.substring(6).toInt();
      if (n < 3 || n > 20) { Con.println(F("Refused: tries must be 3-20 (default 5)")); return; }
      saveFailoverTries((uint8_t)n);
      Con.print(F("Failover: "));
      Con.print(n);
      Con.println(F(" dial attempts per site before switching."));
    } else if (arg == "check") {
      if (!foConfigured() || foActive != 1) {
        Con.println(F("Nothing to check -- the board is on site #1 (or failover isn't set up)."));
      } else if (!foSiteConnected) {
        Con.println(F("Site #2 isn't connected either -- the board is already alternating between the sites."));
      } else {
        foLastProbeMs = millis() - FO_PROBE_INTERVAL_MS;
        Con.println(F("Checking site #1 on the next pass (the result shows with //console,on, or see //failover)."));
      }
    } else {
      Con.println(F("Usage: //failover,on|off   //failover,tries,3-20   //failover,check   //failover"));
    }

  } else if (line.startsWith("//remoteip,")) {
    String ipStr = line.substring(strlen("//remoteip,"));
    ipStr.trim();
    IPAddress parsed;
    if (parsed.fromString(ipStr)) {
      saveDcnRemoteIp(parsed);
      Con.print(F("Remote site IP set to "));
      Con.println(peerIP);
      Con.println(F("Existing connection (if any) left alone — use //connect to reconnect now."));
      return;
    }
    String host = extractHostname(ipStr);
    if (host.length() == 0) {
      Con.print(F("Refused: not a valid IP address or hostname: "));
      Con.println(ipStr);
      return;
    }
    saveDcnRemoteHost(host);
    Con.print(F("Remote site set to hostname "));
    Con.println(peerHost);
    resolvePeerHost(true); // look it up now and show the result
    dnsResolveNow = false;
    if (dcnClient.connected() || dcnClient) {
      dcnClient.stop();
      resetDcnAuthState();
    }

  } else if (line.startsWith("//remoteport,")) {
    String portStr = line.substring(strlen("//remoteport,"));
    portStr.trim();
    long portVal = portStr.toInt();
    if (portVal < 1 || portVal > 65535) {
      Con.print(F("Refused: port out of range (1-65535): "));
      Con.println(portStr);
      return;
    }
    saveDcnRemotePort((uint16_t)portVal);
    Con.print(F("Remote site port set to "));
    Con.println(dcnRemotePort);
    Con.println(F("Existing connection (if any) left alone — use //connect to reconnect now."));

  } else if (line.startsWith("//localport,")) {
    String portStr = line.substring(strlen("//localport,"));
    portStr.trim();
    long portVal = portStr.toInt();
    if (portVal < 1 || portVal > 65535) {
      Con.print(F("Refused: port out of range (1-65535): "));
      Con.println(portStr);
      return;
    }
    saveDcnLocalPort((uint16_t)portVal);
    Con.print(F("Local DCN listen port set to "));
    Con.println(dcnLocalPort);
    Con.println(F("Listening socket rebound now. Any existing connection was left alone."));

  } else if (line.startsWith("//audioport,")) {
    String portStr = line.substring(strlen("//audioport,"));
    portStr.trim();
    long portVal = portStr.toInt();
    if (portVal < 1 || portVal > 65535) {
      Con.print(F("Refused: port out of range (1-65535): "));
      Con.println(portStr);
      return;
    }
    saveAudioUdpPort((uint16_t)portVal);
    Con.print(F("Audio UDP port set to "));
    Con.println(audioUdpPort);
    Con.println(F("Rebound now. Peer must be set to the same port to hear you."));

  } else if (line.startsWith("//heartbeatport,")) {
    String portStr = line.substring(strlen("//heartbeatport,"));
    portStr.trim();
    long portVal = portStr.toInt();
    if (portVal < 1 || portVal > 65535) {
      Con.print(F("Refused: port out of range (1-65535): "));
      Con.println(portStr);
      return;
    }
    saveHeartbeatUdpPort((uint16_t)portVal);
    Con.print(F("Heartbeat UDP port set to "));
    Con.println(heartbeatUdpPort);
    Con.println(F("Rebound now. Peer must be set to the same port for the connection LED to work."));

  } else if (line.startsWith("//gpioport,")) {
    String portStr = line.substring(strlen("//gpioport,"));
    portStr.trim();
    long portVal = portStr.toInt();
    if (portVal < 1 || portVal > 65535) {
      Con.print(F("Refused: port out of range (1-65535): "));
      Con.println(portStr);
      return;
    }
    saveGpioUdpPort((uint16_t)portVal);
    Con.print(F("GPIO pass-through UDP port set to "));
    Con.println(gpioUdpPort);
    Con.println(F("Rebound now. Peer must be set to the same port."));

  } else if (line == "//lowtraffic" || line.startsWith("//lowtraffic,")) {
    // v87: see LOW IDLE TRAFFIC
    String arg = line.length() > strlen("//lowtraffic,") ? line.substring(strlen("//lowtraffic,")) : String("");
    arg.trim();
    if (arg == "on") {
      saveLowTraffic(GPIO_REFRESH_LOW_MS, AUDIO_KA_LOW_MS, DCN_KA_LOW_S);
      if (heartbeatSendIntervalMs != HEARTBEAT_SEND_INTERVAL_DEFAULT_MS) saveHeartbeatSendIntervalMs(HEARTBEAT_SEND_INTERVAL_DEFAULT_MS);
      Con.println(F("Low idle traffic ON: GPIO refresh 20 s (the heartbeat carries the GPIO state every second), audio keepalive 15 s, serial keepalive 30 s."));
    } else if (arg == "max") {
      saveLowTraffic(GPIO_REFRESH_LOW_MS, AUDIO_KA_LOW_MS, DCN_KA_LOW_S);
      saveHeartbeatSendIntervalMs(2000);
      Con.println(F("Low idle traffic MAX: as ON, plus a heartbeat every 2 s (link loss and GPIO fail-safe then take about 7 s instead of 3 s)."));
    } else if (arg == "off") {
      saveLowTraffic(GPIO_REFRESH_INTERVAL_MS, AUDIO_KEEPALIVE_INTERVAL_MS, 10);
      if (heartbeatSendIntervalMs == 2000) saveHeartbeatSendIntervalMs(HEARTBEAT_SEND_INTERVAL_DEFAULT_MS);
      Con.println(F("Low idle traffic OFF: the rates from before v87 (GPIO refresh 150 ms, audio keepalive 2 s, serial keepalive 10 s)."));
    } else if (arg.length() > 0) {
      Con.println(F("Use //lowtraffic, //lowtraffic,on, //lowtraffic,max or //lowtraffic,off"));
      return;
    }
    printLowTraffic();

  } else if (line.startsWith("//gpiorefresh,")) {
    long v = line.substring(strlen("//gpiorefresh,")).toInt();
    if (v < 150 || v > 60000) { Con.println(F("Refused: GPIO refresh must be 150-60000 ms (150 = before v87)")); return; }
    saveLowTraffic((uint32_t)v, audioKaMs, dcnKaSec);
    printLowTraffic();

  } else if (line.startsWith("//audioka,")) {
    long v = line.substring(strlen("//audioka,")).toInt();
    if (v < 1000 || v > 60000) { Con.println(F("Refused: audio keepalive must be 1000-60000 ms (2000 = before v87)")); return; }
    saveLowTraffic(gpioRefreshMs, (uint32_t)v, dcnKaSec);
    if (v > 25000) Con.println(F("Note: over ~25 s some routers forget the audio port's mapping, so audio from the remote may not get through at the start of a transmission."));
    printLowTraffic();

  } else if (line.startsWith("//dcnkeepalive,")) {
    long v = line.substring(strlen("//dcnkeepalive,")).toInt();
    if (v < 5 || v > 255) { Con.println(F("Refused: serial keepalive must be 5-255 s (10 = before v87)")); return; }
    saveLowTraffic(gpioRefreshMs, audioKaMs, (uint8_t)v);
    printLowTraffic();

  } else if (line == "//serial2" || line.startsWith("//serial2,")) {
    String arg = line.length() > strlen("//serial2,") ? line.substring(strlen("//serial2,")) : String("");
    arg.trim();
    if (arg == "on" || arg == "off") {
      saveSerial2(arg == "on", ser2Port, ser2Baud);
      if (arg == "on" && !ser2Uart())
        Con.println(F("Note: no UART serves channel 2 yet -- //serialroute,2 (one UART) or //serialports,2 (next-generation board)."));
    } else if (arg.length() > 0) {
      Con.println(F("Use //serial2, //serial2,on or //serial2,off"));
      return;
    }
    printSerial2Status();

  } else if (line.startsWith("//serial2port,")) {
    long v = line.substring(strlen("//serial2port,")).toInt();
    if (v < 1 || v > 65535) { Con.println(F("Refused: port must be 1-65535")); return; }
    saveSerial2(ser2Enabled, (uint16_t)v, ser2Baud);
    printSerial2Status();

  } else if (line.startsWith("//serial2baud,")) {
    long v = line.substring(strlen("//serial2baud,")).toInt();
    if (v < 300 || v > 921600) { Con.println(F("Refused: baud out of plausible range (300-921600)")); return; }
    saveSerial2(ser2Enabled, ser2Port, (uint32_t)v);
    printSerial2Status();

  } else if (line.startsWith("//serialports,")) {
    long v = line.substring(strlen("//serialports,")).toInt();
    if (v != 1 && v != 2) { Con.println(F("Use //serialports,1 (Rev 1 board, one UART) or //serialports,2 (next-generation board, two UARTs)")); return; }
    if (saveUartLayout((uint8_t)v, uartRoute)) {
      Con.print(F("Serial ports set to "));
      Con.print(v);
      Con.println(F(" -- takes effect after //reboot."));
      if (v == 2 && !mcpPresent) Con.println(F("Only on the next-generation board: IO39/IO40 become channel 2's UART (on a Rev 1 board they're the Status and Link LEDs)."));
      if (v == 1 && mcpPresent) Con.println(F("Note: this is a next-generation board (I/O expander found); with 1, channel 2's UART on IO39/IO40 isn't used."));
    } else {
      printSerial2Status();
    }

  } else if (line.startsWith("//serialroute,")) {
    long v = line.substring(strlen("//serialroute,")).toInt();
    if (v != 1 && v != 2) { Con.println(F("Use //serialroute,1 (the UART is channel 1, DCN) or //serialroute,2 (channel 2)")); return; }
    saveUartLayout(uartCount, (uint8_t)v);
    if (uartCount >= 2) Con.println(F("Note: with two UARTs (//serialports,2) each channel has its own, so //serialroute does nothing."));
    else if (v == 2 && !ser2Enabled) Con.println(F("Note: channel 2 is off -- //serial2,on to connect it to the hub."));
    printSerial2Status();

  } else if (line.startsWith("//dcnbaud,")) {
    String baudStr = line.substring(strlen("//dcnbaud,"));
    baudStr.trim();
    long baudVal = baudStr.toInt();
    if (baudVal < 300 || baudVal > 921600) {
      Con.print(F("Refused: baud out of plausible range (300-921600): "));
      Con.println(baudStr);
      return;
    }
    saveDcnBaud((uint32_t)baudVal);
    Con.print(F("DCN serial baud rate set to "));
    Con.println(dcnBaud);
    Con.println(F("UART reconfigured now. Must match the baud rate of whatever's on the RS-485 bus."));

  } else if (line.startsWith("//pttdelay,")) {
    String msStr = line.substring(strlen("//pttdelay,"));
    msStr.trim();
    long msVal = msStr.toInt();
    if (msVal < 0 || msVal > 60000) {
      Con.print(F("Refused: delay out of range (0-60000 ms): "));
      Con.println(msStr);
      return;
    }
    saveCorOutputTailHangMs((uint32_t)msVal);
    Con.print(F("COR_OUTPUT tail-hang set to "));
    Con.print(corOutputTailHangMs);
    Con.println(F(" ms"));

  } else if (line.startsWith("//audiotimeout,")) {
    String msStr = line.substring(strlen("//audiotimeout,"));
    msStr.trim();
    long msVal = msStr.toInt();
    if (msVal < 0 || msVal > 60000) {
      Con.print(F("Refused: timeout out of range (0-60000 ms): "));
      Con.println(msStr);
      return;
    }
    saveRemoteAudioTimeoutMs((uint32_t)msVal);
    Con.print(F("Remote audio timeout set to "));
    Con.print(remoteAudioTimeoutMs);
    Con.println(F(" ms"));

  } else if (line.startsWith("//hbinterval,")) {
    String msStr = line.substring(strlen("//hbinterval,"));
    msStr.trim();
    long msVal = msStr.toInt();
    if (msVal < 100 || msVal > 60000) {
      Con.print(F("Refused: interval out of range (100-60000 ms): "));
      Con.println(msStr);
      return;
    }
    saveHeartbeatSendIntervalMs((uint32_t)msVal);
    Con.print(F("Heartbeat send interval set to "));
    Con.print(heartbeatSendIntervalMs);
    Con.println(F(" ms"));
    Con.println(F("Consider //hbtimeout too — should stay a few multiples of this."));

  } else if (line.startsWith("//hbtimeout,")) {
    String msStr = line.substring(strlen("//hbtimeout,"));
    msStr.trim();
    long msVal = msStr.toInt();
    if (msVal < 100 || msVal > 120000) {
      Con.print(F("Refused: timeout out of range (100-120000 ms): "));
      Con.println(msStr);
      return;
    }
    saveHeartbeatTimeoutMs((uint32_t)msVal);
    Con.print(F("Heartbeat alive-timeout set to "));
    Con.print(heartbeatTimeoutMs);
    Con.println(F(" ms"));

  } else if (line.startsWith("//reconnectinterval,")) {
    String msStr = line.substring(strlen("//reconnectinterval,"));
    msStr.trim();
    long msVal = msStr.toInt();
    if (msVal < 100 || msVal > 60000) {
      Con.print(F("Refused: interval out of range (100-60000 ms): "));
      Con.println(msStr);
      return;
    }
    saveDcnReconnectIntervalMs((uint32_t)msVal);
    Con.print(F("DCN reconnect attempt interval set to "));
    Con.print(dcnReconnectIntervalMs);
    Con.println(F(" ms"));

  } else if (line.startsWith("//mac,")) {
    String macArg = line.substring(strlen("//mac,"));
    macArg.trim();
    if (macArg == "auto" || macArg == "default") {
      saveMacOverride("");
      Con.println(F("MAC override cleared — will use chip-derived default on next reboot."));
    } else {
      byte parsed[6];
      if (!parseMacString(macArg, parsed)) {
        Con.print(F("Refused: not a valid MAC (expected AA:BB:CC:DD:EE:FF): "));
        Con.println(macArg);
        return;
      }
      saveMacOverride(macArg);
      Con.print(F("MAC override set to "));
      Con.println(macArg);
    }
    Con.println(F("Takes effect on next reboot."));

  } else if (line.startsWith("//dhcp,")) {
    String arg = line.substring(strlen("//dhcp,"));
    arg.trim();
    if (arg == "on") {
      saveUseDhcp(true);
      Con.println(F("DHCP enabled. Takes effect on next reboot."));
    } else if (arg == "off") {
      saveUseDhcp(false);
      Con.println(F("DHCP disabled — will use static config directly. Takes effect on next reboot."));
    } else {
      Con.print(F("Refused: expected //dhcp,on or //dhcp,off, got: "));
      Con.println(arg);
    }

  } else if (line.startsWith("//staticip,")) {
    String ipStr = line.substring(strlen("//staticip,"));
    ipStr.trim();
    IPAddress parsed;
    if (!parsed.fromString(ipStr)) {
      Con.print(F("Refused: not a valid IP address: "));
      Con.println(ipStr);
      return;
    }
    saveStaticIp(parsed);
    Con.print(F("Static IP set to "));
    Con.println(staticIP);
    Con.println(F("Takes effect on next reboot (or next DHCP failure, if DHCP is enabled)."));

  } else if (line.startsWith("//netmask,")) {
    String ipStr = line.substring(strlen("//netmask,"));
    ipStr.trim();
    IPAddress parsed;
    if (!parsed.fromString(ipStr)) {
      Con.print(F("Refused: not a valid netmask: "));
      Con.println(ipStr);
      return;
    }
    saveStaticNetmask(parsed);
    Con.print(F("Static netmask set to "));
    Con.println(staticNetmask);
    Con.println(F("Takes effect on next reboot (or next DHCP failure, if DHCP is enabled)."));

  } else if (line.startsWith("//gateway,")) {
    String ipStr = line.substring(strlen("//gateway,"));
    ipStr.trim();
    IPAddress parsed;
    if (!parsed.fromString(ipStr)) {
      Con.print(F("Refused: not a valid gateway address: "));
      Con.println(ipStr);
      return;
    }
    saveStaticGateway(parsed);
    Con.print(F("Static gateway set to "));
    Con.println(staticGateway);
    Con.println(F("(Also used as DNS server, for simplicity.) Takes effect on next reboot (or next DHCP failure)."));

  } else if (line.startsWith("//rxhpf,") || line.startsWith("//txlpf,") || line.startsWith("//plfilter,")) {
    int comma = line.indexOf(',');
    String name = line.substring(2, comma);
    String arg = line.substring(comma + 1);
    arg.trim();
    // v100: //plfilter,in|out|both,on|off picks the path; plain //plfilter,on|off = input
    bool plIn = true, plOut = false;
    if (name == "plfilter") {
      int c2 = arg.indexOf(',');
      if (c2 >= 0) {
        String path = arg.substring(0, c2);
        path.trim();
        arg = arg.substring(c2 + 1);
        arg.trim();
        if (path == "in") { plIn = true; plOut = false; }
        else if (path == "out") { plIn = false; plOut = true; }
        else if (path == "both") { plIn = true; plOut = true; }
        else arg = "";   // bad path: falls through to the usage line
      }
    }
    if (arg != "on" && arg != "off") {
      Con.print(F("Usage: //"));
      Con.print(name);
      if (name == "plfilter") Con.println(F(",on|off (input)   //plfilter,in|out|both,on|off   (//help,filters explains it)"));
      else Con.println(F(",on|off"));
      return;
    }
    if (name == "plfilter") {   // v100
      if (plIn) plFilterEnabled = (arg == "on");
      if (plOut) {
        plFilterOutEnabled = (arg == "on");
        for (int i = 0; i < PLF_SECTIONS; i++) plfOut[i].z1 = plfOut[i].z2 = 0.0f;
      }
    } else if (name == "rxhpf") rxHpfEnabled = (arg == "on");
    else txLpfEnabled = (arg == "on");
    saveFilterSettings();
    printFilterStatus();

  } else if (line == "//idlemute" || line.startsWith("//idlemute,")) {   // v98
    if (line.length() > strlen("//idlemute,")) {
      String arg = line.substring(strlen("//idlemute,"));
      arg.trim();
      if (arg == "on") idleMuteEnabled = true;
      else if (arg == "off") idleMuteEnabled = false;
      else {
        long ms = arg.toInt();
        if (ms < 200 || ms > 10000) {
          Con.println(F("Usage: //idlemute,on|off   //idlemute,<ms> (200-10000) = how long silent before the DAC mutes"));
          return;
        }
        idleMuteEnabled = true;
        idleMuteHangMs = (unsigned long)ms;
      }
      if (!idleMuteEnabled) setDacMute(false);
      saveFilterSettings();
    }
    printFilterStatus();

  } else if (line == "//audioin" || line == "//audioout") {
    printFilterStatus();

  } else if (line.startsWith("//audioin,") || line.startsWith("//audioout,")) {
    bool isIn = line.startsWith("//audioin,");
    String arg = line.substring(line.indexOf(',') + 1);
    arg.trim();
    uint8_t mode;
    if (arg == "flat") mode = EMPH_FLAT;
    else if (arg == "pre") mode = EMPH_PRE;
    else if (arg == "de") mode = EMPH_DE;
    else {
      Con.println(isIn ? F("Usage: //audioin,flat|pre|de")
                          : F("Usage: //audioout,flat|pre|de"));
      return;
    }
    uint8_t &target = isIn ? audioInEmph : audioOutEmph;
    float beforeDb = emphGain1kDb(target);
    target = mode;
    saveFilterSettings();
    Con.print(isIn ? F("Audio input emphasis: ") : F("Audio output emphasis: "));
    Con.println(emphName(mode));
    float changeDb = emphGain1kDb(mode) - beforeDb;
    if (changeDb < -0.05f || changeDb > 0.05f) {
      Con.print(isIn ? F("Level sent to the network at 1 kHz is now ") : F("Output level at 1 kHz is now "));
      Con.print(changeDb < 0 ? -changeDb : changeDb, 1);
      Con.print(changeDb < 0 ? F(" dB lower -- raise ") : F(" dB higher -- lower "));
      Con.print(isIn ? F("//levelin") : F("//levelout"));
      Con.println(F(" by about 14 to keep the same level."));
    }
    printFilterStatus();

  } else if (line.startsWith("//audiomode") || line.startsWith("//deemph") ||
             line.startsWith("//preemph") || line.startsWith("//empmode")) {
    Con.println(F("Replaced in v78: set each path with //audioin,flat|pre|de and //audioout,flat|pre|de"));
    Con.println(F("(a radio's discriminator and modulator: //audioin,de and //audioout,pre, plus //rxhpf,on //txlpf,on)."));

  } else if (line.startsWith("//emphtc,")) {
    String usStr = line.substring(strlen("//emphtc,"));
    usStr.trim();
    long usVal = usStr.toInt();
    if (usVal < 25 || usVal > 2000) {
      Con.print(F("Refused: time constant out of range (25-2000 us): "));
      Con.println(usStr);
      return;
    }
    emphTcUs = (uint16_t)usVal;
    saveFilterSettings();
    printFilterStatus();

  } else if (line.startsWith("//empfreq,")) {
    Con.println(F("//empfreq was replaced in v76 by //emphtc,<microseconds> (750 = land-mobile/amateur FM standard)."));

  } else if (line == "//filters" || line == "//plfilter") {   // v101: //plfilter alone shows it too
    printFilterStatus();

  } else if (line == "//bitrate") {
    printBitrateStatus();

  } else if (line.startsWith("//bitrate,")) {
    String arg = line.substring(strlen("//bitrate,"));
    arg.trim();
    if (arg == "on") {
      brLiveEnabled = true;
      Con.println(F("Data rate: one [RATE] line per second (IP-level kbps). //bitrate,off to stop, //bitrate for the full table."));
    } else if (arg == "off") {
      brLiveEnabled = false;
      Con.println(F("Data rate lines: OFF"));
    } else if (arg == "reset") {
      brReset();
      Con.println(F("Data rate counters cleared."));
    } else {
      Con.println(F("Usage: //bitrate   //bitrate,on|off|reset"));
    }

  } else if (line == "//levelin" || line == "//levelout" || line == "//rxlevel" || line == "//txlevel") {   // v101
    Con.print(F("Level in (audio in -> network): "));
    Con.print(rxAudioLevel);
    Con.print(F(" %   Level out (network -> audio out): "));
    Con.print(txAudioLevel);
    Con.println(F(" %   (0-100, default 50; //levels shows the peaks)"));

  } else if (line.startsWith("//levelin,") || line.startsWith("//levelout,") ||
             line.startsWith("//rxlevel,") || line.startsWith("//txlevel,")) {
    // v101: //levelin / //levelout; //rxlevel / //txlevel are the old names (hub, DCN, scripts)
    bool isIn = line.startsWith("//levelin,") || line.startsWith("//rxlevel,");
    String lvlStr = line.substring(line.indexOf(',') + 1);
    lvlStr.trim();
    long lvlVal = lvlStr.toInt();
    if (lvlStr.length() == 0 || lvlVal < 0 || lvlVal > 100 || (lvlVal == 0 && lvlStr != "0")) {
      Con.print(F("Refused: level out of range (0-100): "));
      Con.println(lvlStr);
      return;
    }
    if (isIn) saveRxAudioLevel((uint8_t)lvlVal); else saveTxAudioLevel((uint8_t)lvlVal);
    Con.print(isIn ? F("Level in (audio in -> network) set to ") : F("Level out (network -> audio out) set to "));
    Con.print(isIn ? rxAudioLevel : txAudioLevel);
    Con.println(F("% (applied immediately)"));

  } else if (line.startsWith("//inputlevel,")) {
    String lvlStr = line.substring(strlen("//inputlevel,"));
    lvlStr.trim();
    long lvlVal = lvlStr.toInt();
    if (lvlVal < 0 || lvlVal > 30) {
      Con.print(F("Refused: level out of range (0-30 dB): "));
      Con.println(lvlStr);
      return;
    }
    saveMicInputLevel((uint8_t)lvlVal);
    Con.print(F("Mic input (PGA) level set to "));
    Con.print(micInputLevelDb);
    Con.println(F(" dB (applied immediately, snapped to nearest 3dB step)"));

  } else if (line.startsWith("//codec,")) {
    String c = line.substring(strlen("//codec,"));
    c.trim(); c.toLowerCase();
    uint8_t mode;
    if (c == "pcm") mode = AUDIO_PKT_PCM;
    else if (c == "adpcm") mode = AUDIO_PKT_ADPCM;
    else if (c == "ulaw") mode = AUDIO_PKT_ULAW;
    else if (c == "opus") mode = AUDIO_PKT_OPUS;
    else {
      Con.print(F("Refused: unknown codec (pcm, adpcm, ulaw, opus): "));
      Con.println(c);
      return;
    }
    saveAudioCodecMode(mode);
    Con.print(F("Audio codec set to "));
    Con.println(c);

  } else if (line.startsWith("//opusbitrate,")) {
    String bStr = line.substring(strlen("//opusbitrate,"));
    bStr.trim();
    long bVal = bStr.toInt();
    if (bVal < 6000 || bVal > 64000) {
      Con.print(F("Refused: bitrate out of range (6000-64000 bps): "));
      Con.println(bStr);
      return;
    }
    if (adaptiveCodecEnabled) {
      Con.println(F("Note: //adaptive is on, so this will be overridden the next time the tier steps."));
      Con.println(F("Turn off //adaptive,off first if you want a fixed manual bitrate."));
    }
    saveOpusBitrate((uint32_t)bVal);
    Con.print(F("Opus bitrate set to "));
    Con.print(opusBitrate);
    Con.println(F(" bps"));

  } else if (line == "//opusframe" || line.startsWith("//opusframe,") || line == "//opusfec" || line.startsWith("//opusfec,")) {
    bool frameCmd = line.startsWith("//opusframe");
    int comma = line.indexOf(',');
    String arg = comma > 0 ? line.substring(comma + 1) : String("");
    arg.trim();
    if (frameCmd && arg.length() > 0) {
      if (arg != "10" && arg != "20") { Con.println(F("Usage: //opusframe,10|20")); return; }
      opusFrameMs = (arg == "10") ? 10 : 20;
      prefs.begin("roip", false); prefs.putUChar("opusframe", opusFrameMs); prefs.end();
    } else if (!frameCmd && arg.length() > 0) {
      if (arg != "on" && arg != "off") { Con.println(F("Usage: //opusfec,on|off")); return; }
      opusFec = (arg == "on");
      prefs.begin("roip", false); prefs.putBool("opusfec", opusFec); prefs.end();
      applyOpusFec();
    }
    Con.print(F("Opus packets: "));
    Con.print(opusFrameMs);
    Con.print(F(" ms"));
    if (opusFrameMs == 20 && !opus20Active()) Con.print(F(" (sending 10 ms: the remote isn't heard or runs firmware before v85)"));
    Con.print(F(", FEC "));
    Con.println(opusFec ? F("on") : F("off"));
    if (audioCodecMode != AUDIO_PKT_OPUS) Con.println(F("(Applies when //codec,opus is set.)"));

  } else if (line.startsWith("//adaptive,")) {
    String a = line.substring(strlen("//adaptive,"));
    a.trim(); a.toLowerCase();
    if (a != "on" && a != "off") {
      Con.print(F("Refused: must be on or off: "));
      Con.println(a);
      return;
    }
    saveAdaptiveCodec(a == "on");
    Con.print(F("Adaptive Opus bitrate switching: "));
    Con.println(adaptiveCodecEnabled ? F("ON") : F("OFF"));
    if (adaptiveCodecEnabled && audioCodecMode != AUDIO_PKT_OPUS) {
      Con.println(F("Note: current codec isn't Opus, so this has no effect until //codec,opus is set."));
    }

  } else if (line.startsWith("//tone,")) {
    String args = line.substring(strlen("//tone,"));
    int comma1 = args.indexOf(',');
    if (comma1 < 0) {
      Con.println(F("Usage: //tone,<freq_hz>,<duration_ms>[,<level_0-100>]"));
      return;
    }
    String freqStr = args.substring(0, comma1);
    String rest = args.substring(comma1 + 1);
    int comma2 = rest.indexOf(',');
    String durStr = (comma2 < 0) ? rest : rest.substring(0, comma2);
    String lvlStr = (comma2 < 0) ? "" : rest.substring(comma2 + 1);
    freqStr.trim(); durStr.trim(); lvlStr.trim();

    float freqVal = freqStr.toFloat();
    long durVal = durStr.toInt();
    long lvlVal = (lvlStr.length() > 0) ? lvlStr.toInt() : 50;

    if (freqVal < 100 || freqVal > 4000) {
      Con.print(F("Refused: frequency out of range (100-4000 Hz): "));
      Con.println(freqStr);
      return;
    }
    if (durVal < 0 || durVal > 300000) {
      Con.print(F("Refused: duration out of range (0-300000 ms / 5 min): "));
      Con.println(durStr);
      return;
    }
    if (lvlVal < 0 || lvlVal > 100) {
      Con.print(F("Refused: level out of range (0-100): "));
      Con.println(lvlStr);
      return;
    }
    if (pttInputActive) {
      Con.println(F("Refused: PTT_INPUT is currently active — real audio takes priority and would"));
      Con.println(F("immediately cancel the tone. Release PTT_INPUT first."));
      return;
    }
    toneFreqHz = freqVal;
    toneDurationMs = (uint32_t)durVal;
    toneLevel = (uint8_t)lvlVal;
    toneStartMs = millis();
    toneActive = true;
    Con.print(F("Test tone: "));
    Con.print(toneFreqHz);
    Con.print(F(" Hz for "));
    Con.print(toneDurationMs);
    Con.print(F(" ms at "));
    Con.print(toneLevel);
    Con.println(F("% — sending to network peer now."));

  } else if (line.startsWith("//unkeytone,")) {
    String args = line.substring(strlen("//unkeytone,"));
    int comma1 = args.indexOf(',');
    if (comma1 < 0) {
      Con.println(F("Usage: //unkeytone,<freq_hz>,<duration_ms>[,<level_0-100>]  (duration 0 disables it)"));
      return;
    }
    String freqStr = args.substring(0, comma1);
    String rest = args.substring(comma1 + 1);
    int comma2 = rest.indexOf(',');
    String durStr = (comma2 < 0) ? rest : rest.substring(0, comma2);
    String lvlStr = (comma2 < 0) ? "" : rest.substring(comma2 + 1);
    freqStr.trim(); durStr.trim(); lvlStr.trim();

    float freqVal = freqStr.toFloat();
    long durVal = durStr.toInt();
    long lvlVal = (lvlStr.length() > 0) ? lvlStr.toInt() : unkeyToneLevel;

    if (freqVal < 100 || freqVal > 4000) {
      Con.print(F("Refused: frequency out of range (100-4000 Hz): "));
      Con.println(freqStr);
      return;
    }
    if (durVal < 0 || durVal > 10000) {
      Con.print(F("Refused: duration out of range (0-10000 ms, 0 disables): "));
      Con.println(durStr);
      return;
    }
    if (lvlVal < 0 || lvlVal > 100) {
      Con.print(F("Refused: level out of range (0-100): "));
      Con.println(lvlStr);
      return;
    }
    saveUnkeyTone(freqVal, (uint32_t)durVal, (uint8_t)lvlVal);
    if (durVal == 0) {
      Con.println(F("Unkey tone disabled."));
    } else {
      Con.print(F("Unkey tone: "));
      Con.print(unkeyToneFreqHz);
      Con.print(F(" Hz for "));
      Con.print(unkeyToneDurationMs);
      Con.print(F(" ms at "));
      Con.print(unkeyToneLevel);
      Con.println(F("% — will play automatically when PTT_INPUT releases."));
    }

  } else if (line.startsWith("//unkeypredelay,")) {
    String msStr = line.substring(strlen("//unkeypredelay,"));
    msStr.trim();
    long msVal = msStr.toInt();
    if (msVal < 0 || msVal > 10000) {
      Con.print(F("Refused: delay out of range (0-10000 ms): "));
      Con.println(msStr);
      return;
    }
    saveUnkeyPreDelayMs((uint32_t)msVal);
    Con.print(F("Unkey pre-tone delay set to "));
    Con.print(unkeyPreDelayMs);
    Con.println(F(" ms"));

  } else if (line.startsWith("//unkeypostdelay,")) {
    String msStr = line.substring(strlen("//unkeypostdelay,"));
    msStr.trim();
    long msVal = msStr.toInt();
    if (msVal < 0 || msVal > 10000) {
      Con.print(F("Refused: delay out of range (0-10000 ms): "));
      Con.println(msStr);
      return;
    }
    saveUnkeyPostDelayMs((uint32_t)msVal);
    Con.print(F("Unkey post-tone delay set to "));
    Con.print(unkeyPostDelayMs);
    Con.println(F(" ms"));
    Con.println(F("An end-of-sequence marker is sent the instant this delay finishes, so the"));
    Con.println(F("remote COR_OUTPUT drops almost immediately (network latency only) rather than"));
    Con.print(F("waiting out its normal audio timeout + tail-hang (that combined ~"));
    Con.print(remoteAudioTimeoutMs + corOutputTailHangMs);
    Con.println(F(" ms only applies as a fallback if that marker packet is lost)."));

  } else if (line.startsWith("//unkeybeeps,")) {
    String cntStr = line.substring(strlen("//unkeybeeps,"));
    cntStr.trim();
    long cntVal = cntStr.toInt();
    if (cntVal < 1 || cntVal > 3) {
      Con.print(F("Refused: beep count must be 1, 2, or 3: "));
      Con.println(cntStr);
      return;
    }
    saveUnkeyBeepCount((uint8_t)cntVal);
    Con.print(F("Unkey tone set to "));
    Con.print(unkeyBeepCount);
    Con.println(unkeyBeepCount == 1 ? F(" beep") : F(" beeps"));
    if (unkeyBeepCount > 1) {
      Con.print(F("Gap between beeps: "));
      Con.print(unkeyBeepGapMs);
      Con.println(F(" ms (see //unkeybeepgap to change it)"));
    }

  } else if (line.startsWith("//unkeybeepgap,")) {
    String msStr = line.substring(strlen("//unkeybeepgap,"));
    msStr.trim();
    long msVal = msStr.toInt();
    if (msVal < 0 || msVal > 5000) {
      Con.print(F("Refused: gap out of range (0-5000 ms): "));
      Con.println(msStr);
      return;
    }
    saveUnkeyBeepGapMs((uint32_t)msVal);
    Con.print(F("Gap between beeps set to "));
    Con.print(unkeyBeepGapMs);
    Con.println(F(" ms"));
    if (unkeyBeepCount == 1) {
      Con.println(F("(Has no effect with beep count 1 — see //unkeybeeps.)"));
    }

  } else if (line == "//connect") {
    if (peerHost.length() > 0) resolvePeerHost(true); // refresh a hostname before re-dialing
    if (peerIP == IPAddress(0, 0, 0, 0)) {
      Con.println(F("No remote site address yet -- set one with //remoteip (IP or hostname), or wait for its DNS lookup"));
      Con.println(F("(this is why //connect can appear to silently do nothing without it)"));
      return;
    }
    Con.println(F("Forcing reconnect attempt..."));
    if (dcnClient.connected() || dcnClient) {
      dcnClient.stop();
    }
    resetDcnAuthState();
    // Dial on the next serviceDcnConnection() pass and drop any backoff.
    dcnDialSoon();

  } else if (line == "//version") {                 // v105: one line; the history is //version,all
    Con.println(F("ROIP firmware v" FW_VERSION_NUM ", 2026-12-04 (product " FW_PRODUCT "; //version,all for the change history)"));

  } else if (line == "//version,all") {
    Con.println(FIRMWARE_VERSION);

  } else if (line == "//fwstatus") {                // v103: network firmware update
    printFwStatus();

  } else if (line.startsWith("//fwupdate,")) {
    String a = rawLine;                             // the URL is case-sensitive: not the lowercased line
    a.trim();
    a = a.substring(strlen("//fwupdate,"));
    fwuStart(a, hubCmdRunning);

  } else if (line == "//fwupdate") {
    Con.println(F("Usage: //fwupdate,http://server:port/fw/file.bin[,size[,sha256]]  (roip-hub's Admin > Firmware page does this for you)"));

  } else if (line == "//fwcancel") {
    if (fwuState == FWU_CONNECT || fwuState == FWU_HEADERS || fwuState == FWU_BODY) { fwuFail("cancelled"); Con.println(F("Firmware download cancelled; the running firmware stays.")); }
    else Con.println(F("No firmware download running."));

  } else if (line == "//fwconfirm") {
    if (otaTrial) { otaConfirm("confirmed by hand"); Con.println(F("This firmware is now the one the board keeps.")); }
    else Con.println(F("Nothing to confirm: this firmware isn't on trial."));

  } else if (line == "//fwrollback") {
    Con.println(F("Goes back to the firmware in the other slot and reboots. Type //fwrollback,confirm to do it."));

  } else if (line == "//fwrollback,confirm") {
    otaRollback("rolled back by hand");

  } else if (line == "//partitions") {
    printPartitions();

  } else if (line == "//export") {                  // v103: settings backup as //import lines
    exportSettings(!hubCmdRunning);   // from the hub: without the link passwords

  } else if (line.startsWith("//import,")) {
    String a = rawLine;                             // values are case-sensitive
    a.trim();
    importSetting(a.substring(strlen("//import,")));

  } else if (line == "//import") {
    Con.println(F("Usage: //import,key=type:value -- paste the lines //export printed, then //reboot."));

  } else if (line == "//get") {                     // v102: for roip-hub's Remote administration page (read-only)
    printSettingsKV();

  } else if (line == "//factoryreset") {
    Con.println(F("This erases ALL stored settings (password, remote IP/port, MAC"));
    Con.println(F("override, static IP, audio levels, timing) and reboots."));
    Con.println(F("Type //factoryreset,confirm to proceed."));

  } else if (line == "//factoryreset,confirm") {
    Con.println(F("Factory reset confirmed. Clearing NVS and rebooting..."));
    prefs.begin("roip", false);
    prefs.clear();
    prefs.end();
    delay(500);
    ESP.restart();

  } else if (line == "//net" || line == "//config,all") {
    printNetStatus();

  } else if (line == "//config") {                 // v101: the sections
    printConfigTopics();

  } else if (line.startsWith("//config,")) {
    String t = line.substring(strlen("//config,"));
    t.trim();
    int i = topicIndex(t, CFG_NAME, CFG_TOPICS);
    if (i < 0) {
      Con.print(i == -2 ? F("More than one section starts with: ") : F("No such section: "));
      Con.println(t);
      printConfigTopics();
    } else printConfigTopic(i);

  } else if (line == "//status" || line == "//info") {
    printSimpleStatus();

  } else if (line == "//status,detail") {
    printLinkStatus();

  } else if (line == "//reboot") {
    Con.println(F("Rebooting..."));
    delay(200);
    ESP.restart();

  } else if (line.startsWith("//diag,")) {
    String arg = line.substring(strlen("//diag,"));
    arg.trim();
    if (arg == "on") {
      diagVerbose = true;
      Con.println(F("Diagnostic logging: ON (PTT transitions, capture stats, jitter buffer deltas)"));
    } else if (arg == "off") {
      diagVerbose = false;
      Con.println(F("Diagnostic logging: OFF"));
    } else {
      Con.println(F("Usage: //diag,on|off"));
    }

  } else if (line == "//driftcorrect" || line.startsWith("//driftcorrect,")) {
    String arg = line.length() > strlen("//driftcorrect,") ? line.substring(strlen("//driftcorrect,")) : String("");
    arg.trim();
    if (arg == "on") rsEnabled = true;
    else if (arg == "off") rsEnabled = false;
    else if (arg.length() > 0) {
      Con.println(F("Usage: //driftcorrect,on|off   (//driftcorrect shows the current state)"));
      return;
    }
    Con.print(F("Clock-drift resampling: "));
    Con.print(rsEnabled ? F("ON") : F("OFF"));
    Con.print(F(", correction now "));
    Con.print(rsPpm, 1);
    Con.print(F(" ppm, average buffer depth "));
    Con.print(rsDepthAvg, 2);
    Con.print(F(" frames (target "));
    Con.print(jbTarget);
    Con.println(F(")"));

  } else if (line == "//displaykey" || line.startsWith("//displaykey,")) {   // v95
    String arg = line.length() > 12 ? line.substring(13) : String("");
    arg.trim();
    if (arg == "full") {   // v97: the key itself, on the USB console only (nothing saved, nothing on the display)
      if (conCaptureActive) { Con.println(F("//displaykey,full works on the USB console only")); return; }
      Con.println(F("Link key (keep it private -- anyone who has it can join your links):"));
      Con.print(F("  Site #1 key:  "));
      Con.println(foPass[0].length() ? foPass[0] : String("(none set)"));
      if (foConfigured() || foPass[1].length()) {
        Con.print(F("  Site #2 key:  "));
        Con.println(foPass[1].length() ? foPass[1] : String("(same as site #1)"));
      }
      if (foPass[0] == DCN_DEFAULT_PASSWORD) Con.println(F("  (site #1 is still the factory default -- set your own with //setpassword or //genkey)"));
      return;
    }
    if (arg == "on" || arg == "off") {
      displayKey = (arg == "on");
      prefs.begin("roip", false);
      prefs.putBool("dispkey", displayKey);
      prefs.end();
    } else if (arg.length()) {
      Con.println(F("Usage: //displaykey,on|off|full"));
      return;
    }
    Con.println(displayKey ? F("Key fingerprint on the SECURITY page: shown (saved)") : F("Key fingerprint on the SECURITY page: hidden (saved)"));

  } else if (line.startsWith("//display,")) {
    String arg = line.substring(strlen("//display,"));
    arg.trim();
    if (arg == "on") {
      displayEnabled = true;
      Con.println(F("Display: ON"));
    } else if (arg == "off") {
      displayEnabled = false;
      Con.println(F("Display: OFF (all drawing/writing skipped entirely)"));
    } else {
      Con.println(F("Usage: //display,on|off"));
    }

  } else if (line.startsWith("//instrumentation,")) {
    String arg = line.substring(strlen("//instrumentation,"));
    arg.trim();
    if (arg == "on") {
      instrumentationEnabled = true;
      Con.println(F("Instrumentation ([STALL]/[PERIOD]/[DIAG] prints): ON"));
    } else if (arg == "off") {
      instrumentationEnabled = false;
      Con.println(F("Instrumentation ([STALL]/[PERIOD]/[DIAG] prints): OFF"));
    } else {
      Con.println(F("Usage: //instrumentation,on|off"));
    }

  } else if (line.startsWith("//console,")) {
    String arg = line.substring(strlen("//console,"));
    arg.trim();
    if (arg == "on") {
      consoleOutputEnabled = true;
      Con.println(F("Console logging: ON"));
    } else if (arg == "off") {
      // Print the confirmation BEFORE muting so it's always visible.
      Con.println(F("Console logging: OFF (command replies still shown; //console,on to restore)"));
      consoleOutputEnabled = false;
    } else {
      Con.println(F("Usage: //console,on|off"));
    }

  } else if (line.startsWith("//localgpio") || line.startsWith("//remotegpio")) {
    // //localgpio1,on|off  //localgpio2,on|off   -- force this board's outputs
    // //remotegpio1,on|off //remotegpio2,on|off  -- force what's sent to the peer
    bool local = line.startsWith("//localgpio");
    String rest = line.substring(local ? strlen("//localgpio") : strlen("//remotegpio"));
    int comma = rest.indexOf(',');
    String numStr = (comma < 0) ? rest : rest.substring(0, comma);
    String arg = (comma < 0) ? String("") : rest.substring(comma + 1);
    numStr.trim(); arg.trim();
    if ((numStr != "1" && numStr != "2") || (arg != "on" && arg != "off")) {
      Con.println(local ? F("Usage: //localgpio1,on|off  or  //localgpio2,on|off")
                           : F("Usage: //remotegpio1,on|off  or  //remotegpio2,on|off"));
      return;
    }
    int idx = (numStr == "1") ? 0 : 1;
    int8_t val = (arg == "on") ? 1 : 0;
    if (local) {
      gpioOutForce[idx] = val;
      applyGpioOutputs();
      Con.print(F("Local GPIO output "));
    } else {
      gpioInForce[idx] = val;
      // serviceGpioPassthrough() sends the change to the peer on its next pass
      Con.print(F("Remote GPIO output "));
    }
    Con.print(idx + 1);
    Con.print(F(" forced "));
    Con.print(val ? F("ON") : F("OFF"));
    Con.println(local ? F(" (peer updates ignored until //gpiorelease)")
                         : F(" (sent to the peer; local input ignored until //gpiorelease)"));
    if (!local && peerIP == IPAddress(0, 0, 0, 0)) {
      Con.println(F("Note: no remote site address is set, so nothing can be sent yet."));
    }

  } else if (line == "//gpiorelease") {
    gpioOutForce[0] = gpioOutForce[1] = -1;
    gpioInForce[0] = gpioInForce[1] = -1;
    applyGpioOutputs(); // outputs go back to the peer's last request
    Con.println(F("All GPIO forcing released -- inputs and outputs back to normal pass-through."));

  } else if (line == "//setup") {
    setupStart();

  } else if (line == "//timingreset") {
    tsLoopMaxBoot = 0;
    tsLoopMaxBootWhat = nullptr;
    tsLoopMaxCur = tsLoopMaxPrev = 0;
    tsLateMaxBoot = 0;
    tsLateMaxCur = tsLateMaxPrev = 0;
    tsDacStarveCount = 0;
    tsDacQueueMinMs = -1;
    tsResetMs = millis();
    Con.println(F("Timing statistics cleared."));

  } else if (line == "//rs485hw" || line.startsWith("//rs485hw,")) {
    String arg = line.length() > strlen("//rs485hw,") ? line.substring(strlen("//rs485hw,")) : String("");
    arg.trim();
    if (arg == "on" || arg == "off") {
      saveRs485HwDir(arg == "on");
      Con.print(F("RS-485 hardware direction control set "));
      Con.print(rs485HwDir ? F("ON") : F("OFF"));
      Con.println(F(" -- takes effect after //reboot."));
      if (rs485HwDir) {
        Con.println(F("Before relying on it, scope PIN_485_DIR against the TX line: it must be high exactly"));
        Con.println(F("while bytes are on the bus. //rs485hw,off and //reboot returns to firmware control."));
      }
    } else if (arg.length() > 0) {
      Con.println(F("Usage: //rs485hw,on|off   (//rs485hw shows the current state)"));
    } else {
      Con.print(F("RS-485 direction: "));
      Con.print(rs485HwActive ? F("UART hardware") : F("firmware (flush)"));
      if (rs485HwDir != rs485HwActive) Con.print(rs485HwDir ? F(", hardware after //reboot") : F(", firmware after //reboot"));
      Con.println();
    }

  } else if (line == "//dacprime" || line.startsWith("//dacprime,")) {
    String arg = line.length() > strlen("//dacprime,") ? line.substring(strlen("//dacprime,")) : String("");
    arg.trim();
    if (arg.length() > 0) {
      long v = arg.toInt();
      if (v < DAC_PRIME_MIN || v > DAC_PRIME_MAX) {
        Con.print(F("Refused: DAC prime must be "));
        Con.print(DAC_PRIME_MIN);
        Con.print(F("-"));
        Con.print(DAC_PRIME_MAX);
        Con.println(F(" frames"));
        return;
      }
      if ((uint8_t)v != dacPrimeFrames) {
        saveDacPrimeFrames((uint8_t)v);
        if (i2sPlayoutPrimed) Con.println(F("Applied now (one short gap or skip in any audio playing at this moment)."));
      }
    }
    Con.print(F("DAC prime: "));
    Con.print(dacPrimeFrames);
    Con.print(F(" frames -- rides out loop() stalls up to ~"));
    Con.print(dacPrimeFrames * FRAME_DURATION_MS);
    Con.print(F(" ms, adds "));
    Con.print((dacPrimeFrames - DAC_PRIME_DEFAULT) * FRAME_DURATION_MS);
    Con.println(F(" ms latency vs the default of 3"));

  } else if (line == "//ping" || line.startsWith("//ping,")) {
    String args = line.length() > 7 ? line.substring(7) : String("");
    args.trim();
    if (args == "stop") {
      if (pingState == PING_IDLE) Con.println(F("No ping is running."));
      else netPingStop();
      return;
    }
    String host = args;
    int count = PING_DEFAULT_COUNT;
    int c = args.indexOf(',');
    if (c >= 0) {
      host = args.substring(0, c);
      count = args.substring(c + 1).toInt();
    }
    host.trim();
    if (host.length() == 0) host = "8.8.8.8";
    if (count < 1 || count > 20) {
      Con.println(F("Refused: count must be 1-20. Usage: //ping[,ip or hostname[,count]]  //ping,stop"));
      return;
    }
    netPingStart(host, count, false, 0, 0);

  } else if (line == "//setaddr" || line.startsWith("//setaddr,")) {
    if (line.length() > strlen("//setaddr,")) {
      String arg = line.substring(strlen("//setaddr,"));
      arg.trim();
      long v;
      if (arg == "off") {
        v = 0;
      } else {
        bool digits = arg.length() > 0 && arg.length() <= 2;
        for (unsigned int i = 0; i < arg.length(); i++) if (arg.charAt(i) < '0' || arg.charAt(i) > '9') digits = false;
        if (!digits) {
          Con.println(F("Usage: //setaddr,1-99   //setaddr,0 (or off) = command processor off"));
          return;
        }
        v = arg.toInt();
      }
      prefs.begin("roip", false);
      prefs.putUChar("dcnaddr", (uint8_t)v);
      prefs.end();
      dcnSelfAddr = (uint8_t)v;
      dcnParserReset(DCN_DIR_BUS);
      dcnParserReset(DCN_DIR_NET);
    }
    if (dcnSelfAddr == 0) {
      Con.println(F("DCN address: off -- the DCN bridge is fully transparent."));
    } else {
      Con.printf("DCN address: %02u -- frames /xx%02u:...:XX from the RS-485 bus or the network are run here\r\n",
                 (unsigned)dcnSelfAddr, (unsigned)dcnSelfAddr);
      Con.println(F("and not forwarded; all other traffic passes through. Give the other board a different address."));
    }

  } else if (line == "//linktest") {
    linkTestStart();

  } else if (line == "//jitter" || line.startsWith("//jitter,")) {
    String arg = line.length() > strlen("//jitter,") ? line.substring(strlen("//jitter,")) : String("");
    arg.trim();
    if (arg == "auto") {
      saveJitterMode(0);
    } else if (arg.length() > 0) {
      long v = arg.toInt();
      if (v < (long)JB_TARGET_FIXED_MIN || v > (long)JB_TARGET_MAX) {
        Con.println(F("Usage: //jitter,auto  or  //jitter,3-10 (frames of 10 ms)"));
        return;
      }
      saveJitterMode((uint8_t)v);
    }
    Con.print(F("Jitter buffer: "));
    Con.print(jbTarget * FRAME_DURATION_MS);
    Con.print(F(" ms"));
    Con.println(jbMode ? F(" (fixed; //jitter,auto to adapt)") : F(" (auto: grows on repeated underruns up to 100 ms, back to 60 ms after 10 quiet minutes)"));

  } else if (line == "//looptest") {
    loopTestStart();

  } else if (line == "//levels" || line.startsWith("//levels,")) {
    String arg = line.length() > strlen("//levels,") ? line.substring(strlen("//levels,")) : String("");
    arg.trim();
    if (arg == "on") {
      levelsLive = true;
      Con.println(F("Level meter: one [LEVEL] line per second (input is measured even without PTT). //levels,off to stop."));
    } else if (arg == "off") {
      levelsLive = false;
      Con.println(F("Level meter lines: OFF"));
    } else if (arg.length() > 0) {
      Con.println(F("Usage: //levels   //levels,on|off"));
    } else {
      char a[16], b[16];
      fmtDbfs(a, sizeof(a), lvlInPeak, lvlInSeen);
      fmtDbfs(b, sizeof(b), lvlOutPeak, lvlOutSeen);
      Con.println(F("--- Audio levels, peak over the last second (aim for -6 to -3 dBFS on speech) ---"));
      Con.print(F("  Input  (audio in, after //inputlevel and //levelin):  "));
      Con.print(a);
      Con.print(F(" dBFS"));
      if (lvlInClip) { Con.print(F("  CLIPPING ")); Con.print(lvlInClip); Con.print(F(" samples -- lower //inputlevel or //levelin")); }
      Con.println();
      if (!lvlInSeen) Con.println(F("           (not measured: hold PTT, show the LEVELS page, or //levels,on)"));
      else {                                                  // v89
        Con.printf("  Input DC offset (from the codec, before the DC blocker): %.2f %%", lvlInDcPct);
        if (fabsf(lvlInDcPct) > 1.0f) Con.print(F("  HIGH -- the codec's ADC high-pass may not be running"));
        Con.println();
      }
      Con.print(F("  Output (to audio out, before //levelout):             "));
      Con.print(b);
      Con.print(F(" dBFS"));
      if (lvlOutClip) { Con.print(F("  CLIPPING ")); Con.print(lvlOutClip); Con.print(F(" samples -- lower //levelin on the remote")); }
      Con.println();
      if (!lvlOutSeen) Con.println(F("           (no audio from the remote in the last second)"));
    }

  } else if (line == "//report") {
    printSupportReport();

  } else if (line == "//history") {
    printConsoleHistory();

  } else if (line == "//dns") {
    Con.print(F("DNS server: "));
    Con.print(Ethernet.dnsServerIP());
    Con.println(staticDns == IPAddress(0, 0, 0, 0) ? F(" (automatic)") : F(" (set with //dns)"));

  } else if (line.startsWith("//dns,")) {
    String arg = line.substring(strlen("//dns,"));
    arg.trim();
    IPAddress d;
    if (arg == "auto") {
      saveDnsServer(IPAddress(0, 0, 0, 0));
      Con.println(F("DNS server: automatic (DHCP-supplied, or the gateway under static config)."));
    } else if (d.fromString(arg)) {
      saveDnsServer(d);
      Con.print(F("DNS server set to "));
      Con.println(d);
    } else {
      Con.println(F("Usage: //dns,x.x.x.x  or  //dns,auto"));
      return;
    }
    if (peerHost.length() > 0) dnsResolveNow = true;

  } else if (line == "//faultlog") {
    printFaultLog();

  } else if (line.startsWith("//faultlog,")) {
    String arg = line.substring(strlen("//faultlog,"));
    arg.trim();
    if (arg == "on") {
      faultLogEnabled = true;
      Con.println(F("Fault logging: ON (//faultlog to view, //faultlog,clear to empty)"));
    } else if (arg == "off") {
      faultLogEnabled = false;
      Con.println(F("Fault logging: OFF (existing records kept -- //faultlog to view)"));
    } else if (arg == "clear") {
      faultLogHead = 0;
      faultLogCount = 0;
      faultLogOverwritten = 0;
      Con.println(F("Fault log cleared."));
    } else {
      Con.println(F("Usage: //faultlog   //faultlog,on|off|clear"));
    }

  } else if (line == "//scopegain") {
    Con.print(F("Scope gain: in="));
    if (scopeGainIn == 0) Con.print(F("auto")); else { Con.print(F("x")); Con.print(scopeGainIn); }
    Con.print(F(" out="));
    if (scopeGainOut == 0) Con.println(F("auto")); else { Con.print(F("x")); Con.println(scopeGainOut); }

  } else if (line.startsWith("//scopegain,")) {
    String args = line.substring(strlen("//scopegain,"));
    int comma = args.indexOf(',');
    if (comma < 0) {
      Con.println(F("Usage: //scopegain,<in|out|both>,<1-16|auto>"));
      return;
    }
    String which = args.substring(0, comma);
    String val = args.substring(comma + 1);
    which.trim(); val.trim();
    uint8_t g;
    if (val == "auto") {
      g = 0;
    } else {
      long v = val.toInt();
      if (v < 1 || v > 16) {
        Con.print(F("Refused: gain must be 1-16 or auto: "));
        Con.println(val);
        return;
      }
      g = (uint8_t)v;
    }
    if (which == "in") saveScopeGains(g, scopeGainOut);
    else if (which == "out") saveScopeGains(scopeGainIn, g);
    else if (which == "both") saveScopeGains(g, g);
    else {
      Con.print(F("Refused: expected in, out, or both: "));
      Con.println(which);
      return;
    }
    Con.print(F("Scope gain set: in="));
    if (scopeGainIn == 0) Con.print(F("auto")); else { Con.print(F("x")); Con.print(scopeGainIn); }
    Con.print(F(" out="));
    if (scopeGainOut == 0) Con.println(F("auto")); else { Con.print(F("x")); Con.println(scopeGainOut); }

  } else if (line == "//help") {                   // v101: the topics
    printHelpTopics();

  } else if (line.startsWith("//help,")) {
    String t = line.substring(strlen("//help,"));
    t.trim();
    int i = (t == "all") ? -1 : topicIndex(t, HELP_NAME, HELP_TOPICS);
    if (t != "all" && i < 0) {
      Con.print(i == -2 ? F("More than one topic starts with: ") : F("No such help topic: "));
      Con.println(t);
      printHelpTopics();
      return;
    }
    helpTopicSel = i;
    if (conCaptureActive || !conEcho) {
      printHelp();                 // a DCN command (no keyboard to page with): all of it
    } else {                       // v90: 20 lines at a time
      pagerBuf = "";
      pagerBuf.reserve(10000);
      pagerCapture = true;
      printHelp();
      pagerCapture = false;
      pagerPos = 0;
      pagerShowPage();
    }
    helpTopicSel = -1;

  } else {
    Con.print(F("Unrecognized console command: "));
    Con.println(line);
    Con.println(F("Type //help for the help topics."));
  }
}

const char* faultTypeName(uint8_t t) {
  switch (t) {
    case FAULT_UNDERRUN:    return "UNDERRUN";
    case FAULT_CONCEALED:   return "LOST FRAME";
    case FAULT_LATE_RESYNC: return "LATE RESYNC";
    case FAULT_JUMP_RESYNC: return "JUMP RESYNC";
    case FAULT_TRIM:        return "TRIM";
    case FAULT_I2S_SHORT:   return "I2S SHORT WR";
    case FAULT_DAC_DRY:     return "DAC DRY";
    case FAULT_GW_DOWN:     return "GATEWAY DOWN";
    case FAULT_GW_OK:       return "GATEWAY OK";
    case FAULT_LOOP_STALL:  return "LOOP STALL";
    case FAULT_ETH_DOWN:    return "ETH DOWN";
    case FAULT_ETH_UP:      return "ETH UP";
    case FAULT_PEER_LOST:   return "PEER LOST";
    case FAULT_PEER_OK:     return "PEER OK";
    case FAULT_DHCP:        return "DHCP";
    case FAULT_DNS_FAIL:    return "DNS FAIL";
    case FAULT_PEER_ADDR:   return "PEER ADDR";
    default:                return "?";
  }
}

void printFaultLog() {
  // Snapshot first so recording during the (slow) print can't shuffle it.
  static FaultRecord snap[FAULT_LOG_SIZE];
  int n = faultLogCount;
  int start = (faultLogHead + FAULT_LOG_SIZE - n) % FAULT_LOG_SIZE;
  for (int i = 0; i < n; i++) snap[i] = faultLog[(start + i) % FAULT_LOG_SIZE];
  uint32_t overwritten = faultLogOverwritten;

  Con.print(F("--- Fault log: "));
  Con.print(n);
  Con.print(F(" record(s), oldest first, logging "));
  Con.print(faultLogEnabled ? F("ON") : F("OFF"));
  if (overwritten > 0) {
    Con.print(F(", "));
    Con.print(overwritten);
    Con.print(F(" older overwritten"));
  }
  Con.print(F(", now @"));
  Con.print(millis());
  Con.println(F("ms ---"));
  if (n == 0) {
    Con.println(faultLogEnabled ? F("(empty)") : F("(empty -- start recording with //faultlog,on)"));
    return;
  }
  char line[96];
  for (int i = 0; i < n; i++) {
    const FaultRecord &r = snap[i];
    char detail[48] = "";
    switch (r.type) {
      case FAULT_UNDERRUN:    snprintf(detail, sizeof(detail), "stream gap %lums", (unsigned long)r.value); break;
      case FAULT_CONCEALED:   snprintf(detail, sizeof(detail), "seq %lu", (unsigned long)r.value); break;
      case FAULT_LATE_RESYNC: snprintf(detail, sizeof(detail), "%lu late in a row", (unsigned long)r.value); break;
      case FAULT_JUMP_RESYNC: snprintf(detail, sizeof(detail), "seq jump %lu", (unsigned long)r.value); break;
      case FAULT_I2S_SHORT:   snprintf(detail, sizeof(detail), "first pass %lu/640 bytes", (unsigned long)r.value); break;
      case FAULT_DAC_DRY:     snprintf(detail, sizeof(detail), "~%lums of silence (estimate)", (unsigned long)r.value); break;
      case FAULT_GW_DOWN:     snprintf(detail, sizeof(detail), "send blocked %lums", (unsigned long)r.value); break;
      case FAULT_LOOP_STALL:  snprintf(detail, sizeof(detail), "%lums, slowest: %s", (unsigned long)r.value,
                                       r.detail ? r.detail : "?"); break;
      case FAULT_DHCP:        snprintf(detail, sizeof(detail), "maintain() code %lu", (unsigned long)r.value); break;
      case FAULT_DNS_FAIL:    snprintf(detail, sizeof(detail), "code %lu", (unsigned long)r.value); break;
      case FAULT_PEER_ADDR:   { IPAddress a((uint32_t)r.value);
                                snprintf(detail, sizeof(detail), "now %u.%u.%u.%u", a[0], a[1], a[2], a[3]); } break;
      default: break;
    }
    if (r.count > 1) {
      snprintf(line, sizeof(line), "%10lums  %-12s x%u over %lums  %s",
               (unsigned long)r.firstMs, faultTypeName(r.type), (unsigned)r.count,
               (unsigned long)(r.lastMs - r.firstMs), detail);
    } else {
      snprintf(line, sizeof(line), "%10lums  %-12s %s",
               (unsigned long)r.firstMs, faultTypeName(r.type), detail);
    }
    Con.println(line);
  }
  Con.println(F("--- end of fault log ---"));
}

// v87: //lowtraffic with no argument.
void printLowTraffic() {
  bool on = gpioRefreshMs > GPIO_REFRESH_INTERVAL_MS || audioKaMs > AUDIO_KEEPALIVE_INTERVAL_MS || dcnKaSec > 10;
  Con.print(F("Low idle traffic: "));
  Con.println(on ? (heartbeatSendIntervalMs >= 2000 ? F("MAX") : F("ON")) : F("off (rates from before v87)"));
  Con.print(F("  Heartbeat           every "));
  Con.print(heartbeatSendIntervalMs);
  Con.println(F(" ms (//hbinterval), with the GPIO state in it"));
  Con.print(F("  GPIO refresh        every "));
  Con.print(gpioRefreshMs);
  Con.println(F(" ms (//gpiorefresh); changes go at once"));
  Con.print(F("  Audio keepalive     every "));
  Con.print(audioKaMs);
  Con.println(F(" ms (//audioka)"));
  Con.print(F("  Serial keepalive    every "));
  Con.print(dcnKaSec);
  Con.println(F(" s (//dcnkeepalive)"));
  Con.print(F("  Remote: "));
  if (!isLinkAlive()) Con.println(F("not heard -- the old rates are used until it is"));
  else if (!(peerCaps & HB_CAP_LOWTRAFFIC)) Con.println(F("older firmware (before v87 / roip-hub 3.30) -- the old rates are used"));
  else {
    Con.print(F("understands the slow rates; it sends heartbeats every "));
    Con.print(peerHbIntervalMs);
    Con.print(F(" ms, GPIO every "));
    Con.print(peerGpioRefreshMs);
    Con.print(F(" ms, keepalives every "));
    Con.print(peerAudioKaMs);
    Con.println(F(" ms"));
  }
  Con.print(F("  In use now: GPIO every "));
  Con.print(effGpioRefreshMs());
  Con.print(F(" ms, keepalive every "));
  Con.print(effAudioKaMs());
  Con.println(F(" ms"));
  uint32_t est = idleBpsEstimate(heartbeatSendIntervalMs, effGpioRefreshMs(), effAudioKaMs(), dcnKaSec, dcnLinkUp(), ser2Up);
  uint32_t old = idleBpsEstimate(HEARTBEAT_SEND_INTERVAL_DEFAULT_MS, GPIO_REFRESH_INTERVAL_MS, AUDIO_KEEPALIVE_INTERVAL_MS, 10, dcnLinkUp(), ser2Up);
  Con.print(F("  Idle traffic out (IP level): about "));
  Con.print(est / 1000.0, 2);
  Con.print(F(" kbps (old rates: "));
  Con.print(old / 1000.0, 2);
  Con.println(F(" kbps). //bitrate measures it."));
}

// v87: //serial2 with no argument.
void printSerial2Status() {
  Con.print(F("Serial ports: "));
  if (uartCount >= 2) {
    Con.print(F("2 (next-generation board): channel 1 on IO17/IO18, channel 2 on IO39 TX / IO40 RX"));
    Con.println(!uartsExplicit && mcpPresent ? F(" -- found its I/O expander") : F(""));
  }
  else {
    Con.print(F("1 (Rev 1 board): the UART on IO17/IO18 serves channel "));
    Con.print(uartRoute);
    Con.println(uartRoute == 2 ? F(" (//serialroute,2) -- channel 1 then has no UART, only DCN commands for this board") : F(" (//serialroute,1)"));
  }
  Con.print(F("Channel 1 (DCN, transparent): "));
  Con.print(dcnLinkUp() ? F("connected") : F("not connected"));
  Con.print(F(", "));
  Con.print(dcnBaud);
  Con.println(F(" baud (//dcnbaud)"));
  Con.print(F("Channel 2: "));
  if (!ser2Enabled) Con.print(F("off (//serial2,on)"));
  else if (!ser2Uart()) Con.print(F("on, but no UART serves it (//serialroute,2 or //serialports,2)"));
  else if (ser2Up) {
    Con.print(F("connected to "));
    Con.print(peerIP);
    Con.print(':');
    Con.print(ser2Port);
    Con.print(F(" for "));
    Con.print((millis() - ser2SessionStartMs) / 1000);
    Con.print(F(" s"));
  } else {
    Con.print(F("dialing "));
    Con.print(peerIP);
    Con.print(':');
    Con.print(ser2Port);
    if (ser2DialFailures) { Con.print(F(", ")); Con.print(ser2DialFailures); Con.print(F(" failed")); }
  }
  Con.print(F(", "));
  Con.print(ser2Baud);
  Con.println(F(" baud (//serial2baud, //serial2port)"));
  Con.print(F("  Channel 2 bytes: "));
  Con.print(ser2BytesToNet);
  Con.print(F(" to the hub, "));
  Con.print(ser2BytesFromNet);
  Con.print(F(" from it, "));
  Con.print(ser2Drops);
  Con.println(F(" dropped with no link"));
  if (ser2Up && (peerCaps & HB_CAP_SER2) && peerHearsKnown())
    Con.println((peerHearsFlags & HEARS_SER2) ? F("  The hub has it.") : F("  The hub doesn't show it connected (yet)."));
}

// v101: help by topic. //help lists the topics, //help,<topic> prints one
// section, //help,all every section (the old full list, paged).

// a topic by name, or by the start of a name while it's unique; -1 none, -2 ambiguous
int topicIndex(const String& t, const char* const* names, int n) {
  for (int i = 0; i < n; i++) if (t == names[i]) return i;
  int hit = -1;
  for (int i = 0; i < n; i++)
    if (t.length() && strncmp(names[i], t.c_str(), t.length()) == 0) { if (hit >= 0) return -2; hit = i; }
  return hit;
}

void printHelpTopics() {
  Con.println(F("--- Help topics (console commands start with //, 115200 baud, not case-sensitive) ---"));
  for (int i = 0; i < HELP_TOPICS; i++) {
    Con.print(F("  //help,"));
    Con.print(HELP_NAME[i]);
    for (int k = strlen(HELP_NAME[i]); k < 10; k++) Con.print(' ');
    Con.print(F("- "));
    Con.println(HELP_DESC[i]);
  }
  Con.println(F("  //help,all       - every section"));
  Con.println(F("Current settings: //config lists its sections, //config,all shows them all."));
}

void printHelpSection(int i) {
  switch (i) {
  case 0:
    Con.println(F("Status:"));
    Con.println(F("  //status (or //info)        - IP addresses, Ethernet, remote device, and whether audio/serial/GPIO work"));
    Con.println(F("  //status,detail             - each channel in each direction, with hints on what to check"));
    Con.println(F("  //config                    - current settings by section (//config,all for all of them; //net = //config,all)"));
    Con.println(F("  //linktest                  - checks the link step by step (Ethernet, gateway, internet, DNS, remote) and says what to fix"));
    Con.println(F("  //report                    - everything support needs in one block (keys hidden); pauses audio ~1 s"));
    Con.println(F("  //looptest                  - echo test on each UDP stream: loss each way, round trip, jitter (remote v83+)"));
    Con.println(F("  //levels  //levels,on|off   - audio input/output peak level in dBFS, once or every second"));
    Con.println(F("  //bitrate                   - data rates per channel: payload, IP and Ethernet kbps"));
    Con.println(F("  //bitrate,on|off|reset      - one [RATE] line per second / stop / clear the averages"));
    Con.println(F("  //version                   - firmware version string"));
    Con.println(F("  //get                       - every audio/codec setting as key=value lines (for roip-hub, read-only)"));
    Con.println(F("  //fwupdate,url[,size,sha]   - fetch new firmware over Ethernet into the other slot, boot it on trial (v103)"));
    Con.println(F("  //fwstatus                  - firmware update progress, slots, last result; //fwcancel stops a download"));
    Con.println(F("  //version, //version,all    - the firmware version in one line / the whole change history"));
    Con.println(F("  //fwconfirm, //fwrollback   - keep the firmware on trial now / go back to the other slot's firmware"));
    Con.println(F("  //partitions                - the flash layout (network updates need ota_0 and ota_1)"));
    Con.println(F("  //export, //import,...      - print all settings as //import lines (a backup) / restore one"));
    Con.println(F("  //faultlog,on|off|clear     - record audio faults/link events to a rolling log (off by default)"));
    Con.println(F("  //faultlog                  - print the fault log, oldest to newest"));
    Con.println(F("  //history                   - list recent commands (Up/Down arrows recall the last 50)"));
    break;
  case 1:
    Con.println(F("Setup:"));
    Con.println(F("  //setup                     - guided setup: addressing, remote site, link password, ports, audio"));
    Con.println(F("  //ping[,ip or name[,n]]     - ping (default 8.8.8.8, 4 requests) to test internet; //ping,stop ends it"));
    Con.println(F("  //factoryreset              - (then //factoryreset,confirm) erases ALL settings and reboots"));
    Con.println(F("  Hold the mode button while powering up: Wi-Fi setup mode (setup page on your phone)."));
    break;
  case 2:
    Con.println(F("Link to the remote site (set these, then //connect):"));
    Con.println(F("  //remoteip,<ip or hostname> - remote site address; a hostname (dynamic DNS) is looked up automatically"));
    Con.println(F("  //remoteport,n              - remote site's DCN TCP port"));
    Con.println(F("  //localport,n               - this board's DCN TCP listen port"));
    Con.println(F("  //setpassword,<key>         - link key, 12+ characters; the same key at the other end (box or hub node)"));
    Con.println(F("  //genkey                    - suggest a strong random key (printed only, not saved)"));
    Con.println(F("  //connect                   - force a DCN reconnect attempt now"));
    Con.println(F("  //audioport,n  //heartbeatport,n  //gpioport,n   - UDP ports (must match the other end)"));
    Con.println(F("  //hbinterval,ms  //hbtimeout,ms  //reconnectinterval,ms"));
    Con.println(F("  //jitter,auto|3-10          - receive buffer: auto (60-100 ms, default) or fixed frames of 10 ms"));
    break;
  case 3:
    Con.println(F("Security (every link is authenticated):"));
    Con.println(F("  //security (or //encrypt)   - level (AUTH/ENCRYPT), state, key fingerprints, counters"));
    Con.println(F("  //encrypt,on|off            - ask for encryption (the link uses the higher of the two ends)"));
    Con.println(F("  //legacy,on|off             - transition only: Rev 90 behaviour, nothing protected (default off)"));
    Con.println(F("  //displaykey,on|off         - show/hide the key fingerprint on the SECURITY page (off by default, saved)"));
    Con.println(F("  //displaykey,full           - print the link key itself here on the console (not the display)"));
    break;
  case 4:
    Con.println(F("Failover (on by default, used once site #2 is set):"));
    Con.println(F("  //remoteip2,<host>[:port]|none - remote site #2 (backup); :port when its serial port differs"));
    Con.println(F("  //setpassword2,<key>|same   - link key for site #2 (same = use site #1's, the default)"));
    Con.println(F("  //failover,on|off           - on: site #1 first, site #2 if #1 fails, back to #1 when it returns"));
    Con.println(F("  //failover,tries,3-20       - dial attempts per site before switching (default 5)"));
    Con.println(F("  //failover  //failover,check - show the state / check site #1 now (normally every 5 min)"));
    break;
  case 5:
    Con.println(F("Network:"));
    Con.println(F("  //dhcp,on|off               - enable/disable DHCP"));
    Con.println(F("  //staticip,x.x.x.x          - static IP (used when DHCP is off or fails)"));
    Con.println(F("  //netmask,x.x.x.x  //gateway,x.x.x.x"));
    Con.println(F("  //dns,x.x.x.x | auto        - DNS server for hostname lookups (//dns shows it)"));
    Con.println(F("  //mac,aa:bb:cc:dd:ee:ff     - manual MAC override"));
    break;
  case 6:
    Con.println(F("Audio levels and codec:"));
    Con.println(F("  //levelin,0-100             - level of audio coming IN from the radio, sent to the network (default 50)"));
    Con.println(F("  //levelout,0-100            - level of network audio going OUT to the radio (default 50)"));
    Con.println(F("                                ~0.64 dB per step above 50; //levelin or //levelout alone shows both."));
    Con.println(F("                                (Old names //rxlevel and //txlevel still work.)"));
    Con.println(F("  //inputlevel,0-30           - input amplifier gain in dB, ahead of //levelin (default 0)"));
    Con.println(F("  //levels  //levels,on|off   - peak levels in dBFS: aim for -6 to -3 on voice"));
    Con.println(F("  //tone,freq_hz,duration_ms[,level_0-100] - send a test tone"));
    Con.println(F("  //codec,pcm|adpcm|ulaw|opus  - codec for audio sent (u-law by default)"));
    Con.println(F("  //opusbitrate,n  //adaptive,on|off"));
    Con.println(F("  //opusframe,10|20            - Opus packet length (default 20: half the header overhead, +10 ms delay)"));
    Con.println(F("  //opusfec,on|off             - Opus forward error correction: rebuilds a single lost packet (default on)"));
    Con.println(F("  //dacprime,3-8              - frames queued in the DAC: stall tolerance vs latency (default 3)"));
    Con.println(F("  //driftcorrect,on|off       - clock-drift resampling on playout (on at boot); //driftcorrect shows it"));
    break;
  case 7:
    Con.println(F("Emphasis and filters (//filters shows them all):"));
    Con.println(F("  //audioin,flat|pre|de       - emphasis on audio in -> network (default de, for a discriminator)"));
    Con.println(F("  //audioout,flat|pre|de      - emphasis on network -> audio out (default pre, for a modulator)"));
    Con.println(F("  //emphtc,us                 - emphasis time constant (default 750 us)"));
    Con.println(F("PL (CTCSS) filter -- removes the sub-audible tone so it isn't passed along:"));
    Con.println(F("  Receiver audio often still carries the PL tone (67-254 Hz). Sent across the link, it would be"));
    Con.println(F("  retransmitted at the far end, where it can clash with that repeater's own tone or open radios"));
    Con.println(F("  that shouldn't open. The PL filter cuts everything below about 230 Hz very steeply; voice"));
    Con.println(F("  (300 Hz and up) is untouched."));
    Con.println(F("  //plfilter                  - show where it is on"));
    Con.println(F("  //plfilter,on|off           - INPUT (audio in -> network): the usual place, strips the tone from your receiver"));
    Con.println(F("  //plfilter,out,on|off       - OUTPUT (network -> audio out): strips a tone arriving from the far end"));
    Con.println(F("                                before your transmitter, when the far end can't filter it (default off)"));
    Con.println(F("  //plfilter,both,on|off      - both paths   (//plfilter,in,on|off = //plfilter,on|off)"));
    Con.println(F("  Tones up to 192.8 Hz are removed (60 dB down); 203.5 to 225.7 Hz only partly (48 to 4 dB);"));
    Con.println(F("  233.6 Hz and up pass. Leave it off if the far end must hear your tone, or with no tone at all."));
    Con.println(F("  With //audioin,de it's recommended: de-emphasis lifts the tone ~13 dB relative to voice."));
    Con.println(F("Other filters:"));
    Con.println(F("  //rxhpf,on|off              - gentler 300 Hz high-pass on the input: strips CTCSS/DCS/DC (default off)"));
    Con.println(F("  //txlpf,on|off              - 3 kHz low-pass on the output: keeps splatter off a modulator (default off)"));
    Con.println(F("  //idlemute,on|off|<ms>      - mute the DAC with nothing to play (default on, 1500 ms); unmutes on sound or COR"));
    break;
  case 8:
    Con.println(F("PTT and unkey:"));
    Con.println(F("  //pttdelay,ms  //audiotimeout,ms"));
    Con.println(F("  //unkeytone,freq_hz,duration_ms[,level]  (duration 0 = off)"));
    Con.println(F("  //unkeypredelay,ms  //unkeypostdelay,ms"));
    Con.println(F("  //unkeybeeps,n  //unkeybeepgap,ms"));
    break;
  case 9:
    Con.println(F("GPIO (testing is cleared by //gpiorelease or a reboot):"));
    Con.println(F("  //localgpio1,on|off  //localgpio2,on|off    - force this board's outputs"));
    Con.println(F("  //remotegpio1,on|off //remotegpio2,on|off   - force the other board's outputs"));
    Con.println(F("  //gpiorelease               - release all forced GPIO"));
    Con.println(F("  //gpioport,n                - GPIO UDP port (must match the other end)"));
    break;
  case 10:
    Con.println(F("Serial channels:"));
    Con.println(F("  //serial2  //serial2,on|off - channel 2 to the hub (needs the hub's serial2_port)"));
    Con.println(F("  //serial2port,n  //serial2baud,n   - hub port (7304) and channel 2 baud (9600)"));
    Con.println(F("  //serialports,1|2           - 1: Rev 1 board (one UART); 2: next-gen (IO39/IO40 is channel 2); after //reboot."));
    Con.println(F("                                Default: 2 if the board's I/O expander is found, else 1"));
    Con.println(F("  //serialroute,1|2           - one UART: channel 1 (DCN, default) or channel 2"));
    Con.println(F("  //dcnbaud,n                 - channel 1 (DCN) baud"));
    Con.println(F("  //rs485hw,on|off            - RS-485 direction by UART hardware (off by default; after //reboot)"));
    break;
  case 11:
    Con.println(F("Low idle traffic (the slow rates need the remote on v87+ or roip-hub 3.30+):"));
    Con.println(F("  //lowtraffic                - show the rates and an idle traffic estimate"));
    Con.println(F("  //lowtraffic,on|max|off     - on (default): GPIO refresh 20 s, keepalives 15/30 s; max: also heartbeat 2 s"));
    Con.println(F("  //gpiorefresh,ms  //audioka,ms  //dcnkeepalive,s   - each one on its own"));
    break;
  case 12:
    Con.println(F("DCN command processor (off until an address is set):"));
    Con.println(F("  //setaddr,1-99 | 0          - this board's DCN address; frames /FFTT:CMD,args:XX with TT = it are run here"));
    Con.println(F("  DCN commands: PING, ROLLCALL, STATUS, NETPING[,host[,n]], or an allowed console command"));
    Con.println(F("  (e.g. /0025:LEVELIN,60:XX = //levelin,60). Addressing, ports, password, reboot etc. are refused."));
    break;
  case 13:
    Con.println(F("Display, debug and system:"));
    Con.println(F("  //display,on|off            - enable/disable ALL display drawing/writing (on by default)"));
    Con.println(F("  //scopegain,in|out|both,n   - scope page gain, 1-16 or auto (default 2); //scopegain shows it"));
    Con.println(F("  //console,on|off            - mute/unmute background log output (command replies always shown; OFF at boot)"));
    Con.println(F("  //diag,on|off               - PTT/capture/jitter-buffer diagnostic logging (off by default)"));
    Con.println(F("  //instrumentation,on|off    - enable/disable [STALL]/[PERIOD]/[DIAG] debug prints (off by default)"));
    Con.println(F("  //timingreset               - clear the worst-case loop/playout timing figures in //config,diag"));
    Con.println(F("  //reboot                    - restart the board (settings kept)"));
    Con.println(F("  //factoryreset              - (then //factoryreset,confirm) erases all settings"));
    Con.println(F("  Mode button: advances the display (SUMMARY -> LINK CHECK -> LINK -> AUDIO -> LEVELS -> SERIAL ->"));
    Con.println(F("  DCN MONITOR -> GPIO -> DATA RATE -> SCOPE IN -> SCOPE OUT -> back to SUMMARY). No auto-rotation."));
    break;
  }
}

void printHelp() {
  if (helpTopicSel >= 0) { printHelpSection(helpTopicSel); return; }
  Con.println(F("--- Console commands (all start with // over USB serial, 115200; not case-sensitive) ---"));
  for (int i = 0; i < HELP_TOPICS; i++) printHelpSection(i);
}

// v101: //config by section. The page is printed as before with output muted
// outside the chosen section (cfgSection() switches it).

void printConfigTopics() {
  Con.println(F("--- Configuration sections ---"));
  for (int i = 0; i < CFG_TOPICS; i++) {
    Con.print(F("  //config,"));
    Con.print(CFG_NAME[i]);
    for (int k = strlen(CFG_NAME[i]); k < 9; k++) Con.print(' ');
    Con.print(F("- "));
    Con.println(CFG_DESC[i]);
  }
  Con.println(F("  //config,all      - every section (same as //net)"));
}

void printConfigTopic(int i) {
  cfgTopicSel = i;
  printNetStatus();
  cfgTopicSel = -1;
  conMute = false;
}

// v70: //config grouped into sections, three aligned columns: setting,
// the console command that changes it (blank = status only), value.
// (Two functions rather than one with a default argument: Arduino's
// auto-generated prototypes repeat default arguments and break the build.)
const int CFG_LABEL_WIDTH = 18;
const int CFG_CMD_WIDTH = 20;

void cfgPad(int printed, int width) {
  for (int i = printed; i < width; i++) Con.print(' ');
}

void cfgSection(const __FlashStringHelper* title) {
  if (cfgTopicSel >= 0) conMute = strcmp((const char*)title, CFG_TITLE[cfgTopicSel]) != 0;   // v101
  Con.println(title);
}

void cfgLabelCmd(const __FlashStringHelper* label, const __FlashStringHelper* cmd) {
  Con.print(F("  "));
  Con.print(label);
  cfgPad(strlen((const char*)label), CFG_LABEL_WIDTH);
  int n = 0;
  if (cmd) {
    Con.print(cmd);
    n = strlen((const char*)cmd);
  }
  cfgPad(n, CFG_CMD_WIDTH);
}

void cfgLabel(const __FlashStringHelper* label) {
  cfgLabelCmd(label, nullptr);
}

void cfgOnOff(bool on) {
  Con.println(on ? F("on") : F("off"));
}

void printNetStatus() {
  unsigned long now = millis();
  Con.println(F("=================== ROIP configuration ==================="));
  Con.println(F("  Setting           Command             Value"));
  if (cfgTopicSel >= 0) conMute = true;   // v101: until the chosen section

  // ---------------------------------------------------------------- DEVICE
  cfgSection(F("DEVICE"));
  cfgLabel(F("Firmware"));
  Con.print(F("v"));
  Con.println(F(FW_VERSION_NUM));
  cfgLabelCmd(F("MAC address"), F("//mac"));
  for (int i = 0; i < 6; i++) {
    if (macAddress[i] < 0x10) Con.print('0');
    Con.print(macAddress[i], HEX);
    if (i < 5) Con.print(':');
  }
  Con.println(macIsOverridden ? F("  (override)") : F("  (chip-derived)"));
  cfgLabel(F("Uptime"));
  Con.print(now / 1000);
  Con.println(F(" s"));

  // ---------------------------------------------------------------- NETWORK
  cfgSection(F("NETWORK"));
  cfgLabel(F("Ethernet link"));
  Con.println(Ethernet.linkStatus() == LinkON ? F("up") : F("DOWN"));
  cfgLabelCmd(F("Addressing"), F("//dhcp"));
  if (!useDhcp) Con.println(F("static"));
  else if (dhcpLeaseActive) Con.println(F("DHCP (lease active)"));
  else Con.println(F("DHCP (no lease, on static fallback)"));
  cfgLabel(F("Current IP"));
  Con.println(Ethernet.localIP());
  cfgLabelCmd(F("Static IP"), F("//staticip"));
  Con.print(staticIP);
  Con.println(useDhcp ? F("  (fallback if DHCP fails)") : F(""));
  cfgLabelCmd(F("Netmask"), F("//netmask"));
  Con.println(staticNetmask);
  cfgLabelCmd(F("Gateway"), F("//gateway"));
  Con.println(staticGateway);
  cfgLabel(F("Gateway check"));
  if (gwUnreachable) {
    Con.print(F("NO ANSWER from "));
    Con.print(nextHopToPeer());
    Con.print(F(" for "));
    Con.print((now - gwBadSinceMs) / 1000);
    Con.print(F(" s ("));
    Con.print(gwFailedSends);
    Con.println(F(" failed sends) -- traffic paused"));
  } else if (gwEverOk) {
    Con.println(F("OK"));
  } else {
    Con.println(F("not checked yet (nothing sent)"));
  }
  cfgLabelCmd(F("DNS server"), F("//dns"));
  Con.print(Ethernet.dnsServerIP());
  Con.println(staticDns == IPAddress(0, 0, 0, 0) ? F("  (automatic)") : F(""));

  // ---------------------------------------------------------------- REMOTE SITE
  cfgSection(F("REMOTE SITE"));
  cfgLabelCmd(F("Security"), F("//security"));   // v91
  if (!secOn()) Con.println(F("LEGACY (//legacy,on) -- nothing protected"));
  else {
    Con.print(secSess.up ? rsl_level_name(secSess.level) : "not connected");
    Con.println(secEncrypt ? F(", encryption requested (//encrypt,on)") : F(", encryption not requested (//encrypt,off)"));
  }
  if (foSiteText[1].length() > 0) {   // v90: failover
    cfgLabelCmd(F("Failover"), F("//failover"));
    Con.print(foEnabled ? F("on, using site #") : F("off, using site #"));
    Con.print(foActive + 1);
    Con.println(foSiteConnected ? F(" (connected)") : F(" (not connected)"));
    cfgLabelCmd(F("Site #1"), F("//remoteip"));
    if (foSiteText[0].length() > 0) Con.println(foSiteText[0]); else Con.println(F("(not set)"));
    cfgLabelCmd(F("Site #2"), F("//remoteip2"));
    Con.print(foSiteText[1]);
    Con.println(foPass[1].length() ? F("  (own password, //setpassword2)") : F("  (site #1's password)"));
    cfgLabel(F("Now using"));
  } else {
    cfgLabelCmd(F("Address"), F("//remoteip"));
  }
  if (peerHost.length() > 0) {
    Con.println(peerHost);
    cfgLabel(F("Resolves to"));
    if (!dnsEverResolved) {
      Con.println(F("(not resolved yet)"));
    } else {
      Con.print(peerIP);
      Con.print(F("  ("));
      Con.print((now - lastDnsSuccessMs) / 1000);
      Con.println(F(" s ago)"));
    }
  } else if (peerIP == IPAddress(0, 0, 0, 0)) {
    Con.println(F("(not set)"));
  } else {
    Con.println(peerIP);
  }
  cfgLabel(F("Heartbeat"));
  if (lastHeartbeatRxMs == 0) {
    Con.println(F("nothing received yet"));
  } else {
    Con.print(isLinkAlive() ? F("ALIVE, last ") : F("STALE, last "));
    Con.print((now - lastHeartbeatRxMs) / 1000);
    Con.println(F(" s ago"));
  }
  cfgLabel(F("Audio from peer"));
  if (lastAudioKeepaliveRxMs == 0 && lastRemotePacketMs == 0) {
    Con.println(F("nothing received yet"));
  } else {
    unsigned long lastAnyAudioRx = max(lastAudioKeepaliveRxMs, lastRemotePacketMs);
    Con.print(F("last packet "));
    Con.print((now - lastAnyAudioRx) / 1000);
    Con.println(F(" s ago"));
  }

  // ---------------------------------------------------------------- DCN LINK
  cfgSection(F("DCN SERIAL LINK"));
  cfgLabel(F("Status"));
  if (!dcnClient.connected()) {
    Con.println(F("disconnected"));
  } else if (dcnWaitingForAuth) {
    Con.println(F("connected, awaiting peer password"));
  } else if (dcnAuthenticated) {
    Con.print(F("authenticated, peer "));
    Con.print(dcnClient.remoteIP());
    Con.print(dcnWeDialed ? F(" (we dialed out, ") : F(" (they dialed in, "));
    Con.print((now - dcnSessionStartMs) / 1000);
    Con.println(F(" s)"));
  } else {
    Con.println(F("connected, not authenticated"));
  }
  cfgLabel(F("Remote's view"));
  if (peerFwVersion >= 86 && peerHearsKnown()) Con.println((peerHearsFlags & HEARS_DCN) ? F("connected") : F("NOT connected"));
  else if (isLinkAlive()) Con.println(F("unknown (remote firmware older than v86)"));
  else Con.println(F("unknown (remote not heard)"));
  cfgLabel(F("Recoveries"));
  Con.print(dcnStaleDrops);
  Con.print(F(" stale connection(s) dropped, "));
  Con.print(dcnReplaced);
  Con.println(F(" replaced by a new connection"));
  cfgLabel(F("Outbound dial"));
  if (dcnDialFailures == 0) {
    Con.println(F("no failures"));
  } else {
    Con.print(dcnDialFailures);
    Con.print(F(" failed in a row, retrying every "));
    Con.print(dcnDialIntervalMs() / 1000);
    Con.println(F(" s"));
  }
  cfgLabel(F("Bytes to peer"));
  Con.print(dcnBytesToNet);
  Con.print(F(" since boot, "));
  Con.print(dcnSessionToNet);
  Con.println(F(" this connection"));
  cfgLabel(F("Bytes from peer"));
  Con.print(dcnBytesFromNet);
  Con.print(F(" since boot, "));
  Con.print(dcnSessionFromNet);
  Con.println(F(" this connection"));
  cfgLabel(F("RS-485 waiting"));
  Con.print(DcnSerial.available());
  Con.println(F(" bytes (unsent)"));
  cfgLabelCmd(F("Link password"), F("//setpassword"));
  // USB console only -- printNetStatus() never writes to the RS-485/DCN side.
  { // v91: the key is never shown -- only its fingerprint
    char fp[20];
    rsl_fingerprint(&secKey[foActive], fp);
    Con.print(F("(set) fingerprint "));
    Con.print(fp);
    Con.println(dcnPassword == DCN_DEFAULT_PASSWORD ? F("  (factory default -- change it)") : F(""));
  }
  cfgLabelCmd(F("RS-485 direction"), F("//rs485hw"));
  Con.print(rs485HwActive ? F("UART hardware") : F("firmware (flush)"));
  if (rs485HwDir != rs485HwActive) Con.print(rs485HwDir ? F("  (hardware after //reboot)") : F("  (firmware after //reboot)"));
  Con.println();
  cfgLabelCmd(F("DCN address"), F("//setaddr"));
  if (dcnSelfAddr == 0) {
    Con.println(F("off (bridge fully transparent)"));
  } else {
    Con.printf("%02u -- %lu command(s) handled, %lu refused\r\n", (unsigned)dcnSelfAddr,
               (unsigned long)dcnCmdCount, (unsigned long)dcnCmdRefused);
  }
  cfgLabelCmd(F("RS-485 baud"), F("//dcnbaud"));
  Con.println(dcnBaud);

  // ---------------------------------------------------------------- BOARD (v88)
  cfgSection(F("BOARD"));
  cfgLabelCmd(F("Board"), F(""));
  Con.println(mcpPresent ? F("next generation (MCP23017 I/O expander at 0x20)") : F("Rev 1 (no I/O expander)"));
  if (mcpPresent) {
    int dip = readDipSwitch();
    cfgLabelCmd(F("DIP switch 1-8"), F(""));
    if (dip < 0) Con.println(F("can't read it (I2C error)"));
    else {
      for (int i = 0; i < 8; i++) { Con.print((dip >> i) & 1 ? F("ON ") : F("off ")); }
      Con.print(F(" = 0x"));
      if (dip < 16) Con.print('0');
      Con.print(dip, HEX);
      Con.print(F(" (MODE "));
      Con.print(dip & 0x0F);
      Con.print(F(", ADDR "));
      Con.print((dip >> 4) & 0x0F);
      Con.println(F(") -- not used yet"));
      if (dipBootValue >= 0 && dip != dipBootValue) {
        cfgLabelCmd(F("  at boot"), F(""));
        Con.print(F("0x"));
        if (dipBootValue < 16) Con.print('0');
        Con.println(dipBootValue, HEX);
      }
    }
    if (mcpI2cErrors) {
      cfgLabelCmd(F("Expander errors"), F(""));
      Con.print(mcpI2cErrors);
      Con.println(F(" I2C errors since boot"));
    }
  }

  // ---------------------------------------------------------------- SERIAL 2 (v87)
  cfgSection(F("SERIAL CHANNEL 2"));
  cfgLabelCmd(F("UARTs"), F("//serialports"));
  Con.print(uartCount >= 2 ? F("2 (IO17/18 = ch 1, IO39/40 = ch 2)") : F("1 (IO17/18)"));
  Con.println(!uartsExplicit && mcpPresent ? F(" -- from the I/O expander") : F(""));
  if (uartCount < 2) {
    cfgLabelCmd(F("UART serves"), F("//serialroute"));
    Con.print(F("channel "));
    Con.println(uartRoute);
  }
  cfgLabelCmd(F("Channel 2"), F("//serial2"));
  if (!ser2Enabled) Con.println(F("off"));
  else if (!ser2Uart()) Con.println(F("on, no UART serves it"));
  else if (ser2Up) { Con.print(F("connected, ")); Con.print((now - ser2SessionStartMs) / 1000); Con.println(F(" s")); }
  else Con.println(F("dialing the hub"));
  cfgLabelCmd(F("Hub TCP port"), F("//serial2port"));
  Con.println(ser2Port);
  cfgLabelCmd(F("Channel 2 baud"), F("//serial2baud"));
  Con.println(ser2Baud);

  // ---------------------------------------------------------------- PORTS
  cfgSection(F("PORTS (must match the peer)"));
  cfgLabelCmd(F("DCN listen TCP"), F("//localport"));
  Con.println(dcnLocalPort);
  cfgLabelCmd(F("DCN remote TCP"), F("//remoteport"));
  Con.println(dcnRemotePort);
  cfgLabelCmd(F("Audio UDP"), F("//audioport"));
  Con.println(audioUdpPort);
  cfgLabelCmd(F("Heartbeat UDP"), F("//heartbeatport"));
  Con.println(heartbeatUdpPort);
  cfgLabelCmd(F("GPIO UDP"), F("//gpioport"));
  Con.println(gpioUdpPort);

  // ---------------------------------------------------------------- AUDIO
  cfgSection(F("AUDIO"));
  cfgLabelCmd(F("Codec (sending)"), F("//codec"));
  switch (audioCodecMode) {
    case AUDIO_PKT_PCM:   Con.println(F("PCM (~256 kbps)")); break;
    case AUDIO_PKT_ADPCM: Con.println(F("ADPCM (~64 kbps)")); break;
    case AUDIO_PKT_ULAW:  Con.println(F("u-law (~128 kbps)")); break;
    case AUDIO_PKT_OPUS:
#ifdef ROIP_HAVE_OPUS
      Con.println(F("Opus"));
#else
      Con.println(F("Opus -- NOT BUILT (ROIP_HAVE_OPUS undefined)"));
#endif
      break;
    default: Con.println(F("unknown")); break;
  }
  cfgLabel(F("Codec (receiving)"));
  // (inline rather than codecLabel(), which only exists in SSD1309 builds)
  switch (lastIncomingCodec) {
    case AUDIO_PKT_PCM:   Con.println(F("PCM")); break;
    case AUDIO_PKT_ADPCM: Con.println(F("ADPCM")); break;
    case AUDIO_PKT_ULAW:  Con.println(F("u-law")); break;
    case AUDIO_PKT_OPUS:  Con.println(F("Opus")); break;
    default:              Con.println(F("nothing received yet")); break;
  }
  cfgLabelCmd(F("Opus bitrate"), F("//opusbitrate"));
  Con.print(opusBitrate);
  Con.println(F(" bps"));
  cfgLabelCmd(F("Opus packets"), F("//opusframe"));
  Con.print(opusFrameMs);
  Con.print(F(" ms"));
  if (opusFrameMs == 20 && !opus20Active()) Con.print(F(" (10 ms in use: remote not heard or older than v85)"));
  Con.println();
  cfgLabelCmd(F("Opus FEC"), F("//opusfec"));
  Con.print(opusFec ? F("on") : F("off"));
  Con.print(F(", "));
  Con.print(opusFecRecovered);
  Con.println(F(" lost frame(s) rebuilt on receive"));
  cfgLabelCmd(F("Adaptive bitrate"), F("//adaptive"));
  if (!adaptiveCodecEnabled) {
    Con.println(F("off"));
  } else {
    Con.print(F("on, tier "));
    Con.println(currentTier == TIER_GOOD ? F("good") : currentTier == TIER_DEGRADED ? F("degraded") : F("poor"));
  }
  cfgLabelCmd(F("Level in"), F("//levelin"));   // v101 (was RX level, //rxlevel)
  Con.print(rxAudioLevel);
  Con.println(F(" %  (audio in -> network)"));
  cfgLabelCmd(F("Level out"), F("//levelout"));   // v101 (was TX level, //txlevel)
  Con.print(txAudioLevel);
  Con.println(F(" %  (network -> audio out)"));
  cfgLabelCmd(F("Mic input (PGA)"), F("//inputlevel"));
  Con.print(micInputLevelDb);
  Con.println(F(" dB"));
  cfgLabelCmd(F("Input emphasis"), F("//audioin"));
  Con.print(emphName(audioInEmph));
  if (audioInEmph == EMPH_PRE) { Con.print(F(" (1 kHz at ")); Con.print(emphGain1kDb(EMPH_PRE), 1); Con.print(F(" dB)")); }
  Con.println();
  cfgLabelCmd(F("Input high-pass"), F("//rxhpf"));
  Con.println(rxHpfEnabled ? F("on (300 Hz)") : F("off"));
  cfgLabelCmd(F("PL filter, input"), F("//plfilter,in"));   // v90
  Con.println(plFilterEnabled ? F("on (removes tones below 230 Hz)") : F("off"));
  cfgLabelCmd(F("PL filter, output"), F("//plfilter,out"));   // v100
  Con.println(plFilterOutEnabled ? F("on (removes tones below 230 Hz)") : F("off"));
  cfgLabelCmd(F("Idle DAC mute"), F("//idlemute"));   // v98
  if (idleMuteEnabled) { Con.print(F("on, after ")); Con.print(idleMuteHangMs); Con.println(F(" ms")); } else Con.println(F("off"));
  cfgLabelCmd(F("Output emphasis"), F("//audioout"));
  Con.print(emphName(audioOutEmph));
  if (audioOutEmph == EMPH_PRE) { Con.print(F(" (1 kHz at ")); Con.print(emphGain1kDb(EMPH_PRE), 1); Con.print(F(" dB)")); }
  Con.println();
  cfgLabelCmd(F("Output low-pass"), F("//txlpf"));
  Con.println(txLpfEnabled ? F("on (3 kHz)") : F("off"));
  cfgLabelCmd(F("Emphasis time c."), F("//emphtc"));
  Con.print(emphTcUs);
  Con.println(F(" us"));
  cfgLabelCmd(F("DAC prime"), F("//dacprime"));
  Con.print(dacPrimeFrames);
  Con.print(F(" frames (stall tolerance ~"));
  Con.print(dacPrimeFrames * FRAME_DURATION_MS);
  Con.println(F(" ms)"));
  cfgLabelCmd(F("Jitter buffer"), F("//jitter"));
  Con.print(jbTarget * FRAME_DURATION_MS);
  Con.print(jbMode ? F(" ms (fixed)") : F(" ms (auto)"));
  if (jbRaises || jbLowers) { Con.print(F(", raised ")); Con.print(jbRaises); Con.print(F(" / lowered ")); Con.print(jbLowers); Con.print(F(" times")); }
  Con.println();
  cfgLabelCmd(F("Drift correction"), F("//driftcorrect"));
  if (!rsEnabled) {
    Con.println(F("off"));
  } else {
    Con.print(rsPpm, 1);
    Con.print(F(" ppm, avg depth "));
    Con.print(rsDepthAvg, 2);
    Con.print(F(" / "));
    Con.print(jbTarget);
    Con.println(F(" frames"));
  }
  cfgLabel(F("Loss incoming"));
  Con.print(measuredLossPct);
  Con.println(F(" %  (measured here)"));
  cfgLabel(F("Loss outgoing"));
  if (lastPeerLossReportMs == 0) {
    Con.println(F("not yet reported"));
  } else {
    Con.print(peerReportedLossPct);
    Con.println(F(" %  (reported by peer)"));
  }

  // ---------------------------------------------------------------- TIMING
  cfgSection(F("TIMING"));
  cfgLabelCmd(F("Audio timeout"), F("//audiotimeout"));
  Con.print(remoteAudioTimeoutMs);
  Con.println(F(" ms"));
  cfgLabelCmd(F("COR tail hang"), F("//pttdelay"));
  Con.print(corOutputTailHangMs);
  Con.println(F(" ms"));
  cfgLabelCmd(F("Heartbeat send"), F("//hbinterval"));
  Con.print(heartbeatSendIntervalMs);
  Con.println(F(" ms"));
  cfgLabelCmd(F("Heartbeat timeout"), F("//hbtimeout"));
  Con.print(heartbeatTimeoutMs);
  Con.println(F(" ms"));
  cfgLabelCmd(F("DCN reconnect"), F("//reconnectinterval"));
  Con.print(dcnReconnectIntervalMs);
  Con.println(F(" ms"));
  cfgLabelCmd(F("GPIO refresh"), F("//gpiorefresh"));
  Con.print(gpioRefreshMs);
  Con.print(F(" ms (in use: "));
  Con.print(effGpioRefreshMs());
  Con.println(F(" ms)"));
  cfgLabelCmd(F("Audio keepalive"), F("//audioka"));
  Con.print(audioKaMs);
  Con.print(F(" ms (in use: "));
  Con.print(effAudioKaMs());
  Con.println(F(" ms)"));
  cfgLabelCmd(F("Serial keepalive"), F("//dcnkeepalive"));
  Con.print(dcnKaSec);
  Con.println(F(" s"));

  // ---------------------------------------------------------------- UNKEY
  cfgSection(F("UNKEY TONE"));
  cfgLabelCmd(F("Tone"), F("//unkeytone"));
  if (unkeyToneDurationMs == 0) {
    Con.println(F("disabled"));
  } else {
    Con.print(unkeyToneFreqHz);
    Con.print(F(" Hz, "));
    Con.print(unkeyToneDurationMs);
    Con.print(F(" ms, "));
    Con.print(unkeyToneLevel);
    Con.println(F(" %"));
  }
  cfgLabelCmd(F("Beeps"), F("//unkeybeeps"));
  Con.println(unkeyBeepCount);
  cfgLabelCmd(F("Beep gap"), F("//unkeybeepgap"));
  Con.print(unkeyBeepGapMs);
  Con.println(F(" ms"));
  cfgLabelCmd(F("Pre-delay"), F("//unkeypredelay"));
  Con.print(unkeyPreDelayMs);
  Con.println(F(" ms"));
  cfgLabelCmd(F("Post-delay"), F("//unkeypostdelay"));
  Con.print(unkeyPostDelayMs);
  Con.println(F(" ms"));
  cfgLabel(F("Now"));
  switch (unkeyPhase) {
    case UNKEY_PHASE_NONE:       Con.print(F("idle")); break;
    case UNKEY_PHASE_PRE_DELAY:  Con.print(F("pre-delay")); break;
    case UNKEY_PHASE_TONE:       Con.print(F("tone")); break;
    case UNKEY_PHASE_POST_DELAY: Con.print(F("post-delay")); break;
  }
  Con.println(toneActive ? F(", //tone test tone playing") : F(""));

  // ---------------------------------------------------------------- GPIO
  cfgSection(F("GPIO PASS-THROUGH"));
  cfgLabelCmd(F("Input 1 (to peer)"), F("//remotegpio1"));
  Con.print(gpioIn1Active ? F("ACTIVE") : F("idle"));
  Con.println(gpioInForce[0] >= 0 ? F("  (forced)") : F(""));
  cfgLabelCmd(F("Input 2 (to peer)"), F("//remotegpio2"));
  Con.print(gpioIn2Active ? F("ACTIVE") : F("idle"));
  Con.println(gpioInForce[1] >= 0 ? F("  (forced)") : F(""));
  cfgLabelCmd(F("Output 1"), F("//localgpio1"));
  Con.print(gpioOut1Active ? F("ON") : F("off"));
  Con.println(gpioOutForce[0] >= 0 ? F("  (forced)") : F(""));
  cfgLabelCmd(F("Output 2"), F("//localgpio2"));
  Con.print(gpioOut2Active ? F("ON") : F("off"));
  Con.println(gpioOutForce[1] >= 0 ? F("  (forced)") : F(""));
  cfgLabel(F("Peer update"));
  if (lastGpioRxMs == 0) {
    Con.println(F("nothing from peer yet"));
  } else {
    Con.print((now - lastGpioRxMs) / 1000);
    Con.print(F(" s ago"));
    Con.println(gpioRxSeqValid ? F("") : F("  (peer firmware < v72, no sequence numbers)"));
  }
  cfgLabel(F("Late pkts ignored"));
  Con.println(gpioStaleDropped);
  {
    int forced = 0;
    for (int i = 0; i < 2; i++) { if (gpioOutForce[i] >= 0) forced++; if (gpioInForce[i] >= 0) forced++; }
    cfgLabelCmd(F("Forced pins"), F("//gpiorelease"));
    if (forced == 0) Con.println(F("none"));
    else { Con.print(forced); Con.println(F(" forced")); }
  }

  // ---------------------------------------------------------------- DIAGNOSTICS
  cfgSection(F("DIAGNOSTICS"));
  cfgLabelCmd(F("Console logging"), F("//console"));
  cfgOnOff(consoleOutputEnabled);
  cfgLabelCmd(F("Diag logging"), F("//diag"));
  cfgOnOff(diagVerbose);
  cfgLabelCmd(F("Instrumentation"), F("//instrumentation"));
  cfgOnOff(instrumentationEnabled);
  cfgLabelCmd(F("Display"), F("//display"));
  cfgOnOff(displayEnabled);
  cfgLabelCmd(F("Key on display"), F("//displaykey"));   // v95
  cfgOnOff(displayKey);
  cfgLabelCmd(F("Scope gain in/out"), F("//scopegain"));
  if (scopeGainIn == 0) Con.print(F("auto")); else { Con.print(F("x")); Con.print(scopeGainIn); }
  Con.print(F(" / "));
  if (scopeGainOut == 0) Con.println(F("auto")); else { Con.print(F("x")); Con.println(scopeGainOut); }
  {
    uint32_t loopRecent = tsLoopMaxCur > tsLoopMaxPrev ? tsLoopMaxCur : tsLoopMaxPrev;
    uint32_t lateRecent = tsLateMaxCur > tsLateMaxPrev ? tsLateMaxCur : tsLateMaxPrev;
    cfgLabelCmd(F("Loop worst"), F("//timingreset"));
    Con.print(tsLoopMaxBoot);
    Con.print(F(" ms"));
    if (tsLoopMaxBootWhat) {
      Con.print(F(" ("));
      Con.print((const __FlashStringHelper*)tsLoopMaxBootWhat);
      Con.print(F(")"));
    }
    Con.print(F(", last 1-2 min "));
    Con.print(loopRecent);
    Con.println(F(" ms"));
    cfgLabel(F("Playout late worst"));
    Con.print(tsLateMaxBoot);
    Con.print(F(" ms, last 1-2 min "));
    Con.print(lateRecent);
    Con.println(F(" ms"));
    cfgLabel(F("DAC queue (est.)"));
    Con.print(dacEstQueueMs);
    Con.print(F(" ms now, lowest "));
    if (tsDacQueueMinMs < 0) Con.println(F("--"));
    else { Con.print(tsDacQueueMinMs); Con.println(F(" ms")); }
    cfgLabel(F("DAC ran dry (est.)"));
    Con.print(tsDacStarveCount);
    Con.print(F(" time(s) since "));
    Con.println(tsResetMs == 0 ? F("boot") : F("//timingreset"));
  }
  cfgLabelCmd(F("Data rate (1 s)"), F("//bitrate"));
  {
    uint32_t outIp = 0, inIp = 0;
    for (int c = 0; c < BR_COUNT; c++) { outIp += brWinIp[0][c]; inIp += brWinIp[1][c]; }
    Con.print(F("out "));
    Con.print(brKbps(outIp, brWinMs), 1);
    Con.print(F(" / in "));
    Con.print(brKbps(inIp, brWinMs), 1);
    Con.println(F(" kbps at IP level"));
  }
  cfgLabelCmd(F("Fault log"), F("//faultlog"));
  Con.print(faultLogEnabled ? F("on, ") : F("off, "));
  Con.print(faultLogCount);
  Con.println(F(" record(s)"));

  conMute = false;
  if (cfgTopicSel < 0) Con.println(F("=========================================================="));
  else Con.println(F("(//config lists the sections, //config,all shows them all)"));
}

// ============================================================================
// BOOT SUMMARY + LINK STATUS (v72)
// printBootSummary(): what boots on the console instead of the full //net
// page. printLinkStatus() (//status, and automatically LINK_REPORT_DELAY_MS
// after boot): each channel, both directions, plus plain-language hints.
// After that report, serviceLinkReport() prints a [LINK] line whenever a
// channel starts or stops working.
// ============================================================================
// (LINK_REPORT_DELAY_MS / linkReportAtMs are declared near the heartbeat
// globals -- setup() uses them, and globals aren't hoisted.)
bool linkReportDone = false;

uint8_t weHearFlags() {
  unsigned long now = millis();
  uint8_t f = 0;
  if (isLinkAlive()) f |= HEARS_HEARTBEAT;
  unsigned long lastAudio = (lastAudioKeepaliveRxMs > lastRemotePacketMs) ? lastAudioKeepaliveRxMs : lastRemotePacketMs;
  if (lastAudio != 0 && (now - lastAudio) < audioAliveMs()) f |= HEARS_AUDIO;
  // v87: the GPIO port itself (heartbeats also carry GPIO now, but the
  // port is what a state change travels on).
  if (lastGpioPortRxMs != 0 && (now - lastGpioPortRxMs) < gpioPortAliveMs()) f |= HEARS_GPIO;
  return f;
}

// Peer-side flags are only current while its heartbeats are arriving.
bool peerHearsKnown() {
  return peerHearsValid && isLinkAlive();
}

void printRemoteShort() {
  if (peerHost.length() > 0) {
    Con.print(peerHost);
    Con.print(F(" -> "));
    if (dnsEverResolved) Con.print(peerIP);
    else Con.print(F("(not resolved yet)"));
  } else if (peerIP == IPAddress(0, 0, 0, 0)) {
    Con.print(F("(not set -- run //setup)"));
  } else {
    Con.print(peerIP);
  }
}

void printDcnShort() {
  if (!dcnClient.connected()) {
    Con.print(F("NOT connected"));
    if (dcnDialFailures > 0) {
      Con.print(F(" ("));
      Con.print(dcnDialFailures);
      Con.print(F(" dial attempts failed)"));
    }
  } else if (dcnWaitingForAuth) {
    Con.print(F("connected, waiting for the peer's password"));
  } else if (dcnAuthenticated) {
    Con.print(dcnWeDialed ? F("working (we dialed out)") : F("working (peer dialed in)"));
  } else {
    Con.print(F("connected, not authenticated"));
  }
}

void printBootSummary() {
  Con.println(F("------------------------------------------------------------"));
  Con.print(F("  This board    "));
  Con.print(Ethernet.localIP());
  if (!useDhcp) Con.print(F("  (static)"));
  else if (dhcpLeaseActive) Con.print(F("  (DHCP)"));
  else Con.print(F("  (DHCP failed -- using static fallback)"));
  Con.println(ethernetLinkOk() ? F("") : F("  -- Ethernet link DOWN"));
  Con.print(F("  Gateway       "));
  Con.println(Ethernet.gatewayIP());
  Con.print(F("  MAC           "));
  for (int i = 0; i < 6; i++) {
    if (macAddress[i] < 0x10) Con.print('0');
    Con.print(macAddress[i], HEX);
    if (i < 5) Con.print(':');
  }
  Con.println(F("  (for a DHCP reservation)"));
  Con.print(F("  Remote site   "));
  printRemoteShort();
  Con.println();
  Con.print(F("  Started by    "));
  Con.print(resetReasonText(bootResetReason));
  if (unexpectedRestarts > 0) {
    Con.print(F("  ("));
    Con.print(unexpectedRestarts);
    Con.print(F(" unexpected restart(s) so far -- //report for details)"));
  }
  Con.println();
  char ports[96];
  snprintf(ports, sizeof(ports), "  Ports         UDP %u audio, %u heartbeat, %u GPIO; TCP %u DCN",
           (unsigned)audioUdpPort, (unsigned)heartbeatUdpPort, (unsigned)gpioUdpPort, (unsigned)dcnLocalPort);
  Con.println(ports);
  Con.print(F("  Link password "));
  Con.println(dcnPassword == DCN_DEFAULT_PASSWORD ? F("factory default -- change it on both boards (//setup)") : F("set"));
  Con.print(F("  Link check in "));
  Con.print(LINK_REPORT_DELAY_MS / 1000);
  Con.println(F(" s.  //status any time, //linktest to find a fault, //setup guided setup, //help commands"));
  if (!consoleOutputEnabled) Con.println(F("  Background logging is off (//console,on to show it)."));
  Con.println(F("------------------------------------------------------------"));
}

// One row of the //status table.
void linkRow(const char* name, const char* proto, uint16_t port, bool weHear, bool known, bool peerHears) {
  char row[96];
  char portStr[16];
  snprintf(portStr, sizeof(portStr), "%s %u", proto, (unsigned)port);
  snprintf(row, sizeof(row), "  %-12s %-10s %-20s %s", name, portStr,
           weHear ? "yes" : "NO", known ? (peerHears ? "yes" : "NO") : "unknown");
  Con.println(row);
}

// v79: //status and //info -- one plain line per item. A channel counts as
// working only when it works in BOTH directions (audio and GPIO use the
// peer's heartbeat report of what it receives; DCN is one TCP connection).
// //status,detail (printLinkStatus) shows each direction and what to check.
void statusLine(const __FlashStringHelper* label, const char* value) {
  char row[120];
  snprintf(row, sizeof(row), "  %-18s %s", (const char*)label, value);
  Con.println(row);
}

// Text for a UDP channel from the two direction flags.
const char* udpChannelText(bool weHear, bool known, bool peerHears) {
  if (weHear && known && peerHears) return "working";
  if (!weHear && known && peerHears) return "NOT working -- nothing arriving from the remote";
  if (weHear && known && !peerHears) return "NOT working -- the remote isn't receiving ours";
  if (weHear && !known) return "receiving from the remote; the other direction is unknown";
  return "NOT working";
}

void printSimpleStatus() {
  char v[96];
  unsigned long now = millis();
  bool eth = ethernetLinkOk();
  uint8_t we = weHearFlags();
  bool known = peerHearsKnown();
  uint8_t peer = peerHearsFlags;
  bool alive = isLinkAlive();
  bool problem = false;

  Con.println(F("--- Status ---"));

  snprintf(v, sizeof(v), "%s  (%s)", Ethernet.localIP().toString().c_str(),
           !useDhcp ? "static" : (dhcpLeaseActive ? "DHCP" : "DHCP failed, static fallback"));
  statusLine(F("My IP address"), v);

  if (!eth) { statusLine(F("Ethernet"), "NOT connected -- check the cable"); problem = true; }
  else if (gwUnreachable) { statusLine(F("Ethernet"), "connected, but the gateway doesn't answer -- check IP/netmask/gateway"); problem = true; }
  else statusLine(F("Ethernet"), "connected");

  if (peerHost.length() > 0) {
    if (dnsEverResolved) snprintf(v, sizeof(v), "%s  (%s)", peerHost.c_str(), peerIP.toString().c_str());
    else snprintf(v, sizeof(v), "%s  (not resolved yet)", peerHost.c_str());
  } else if (peerIP == IPAddress(0, 0, 0, 0)) {
    snprintf(v, sizeof(v), "not set -- run //setup");
    problem = true;
  } else {
    snprintf(v, sizeof(v), "%s", peerIP.toString().c_str());
  }
  statusLine(F("Remote IP address"), v);
  if (foConfigured()) {   // v90
    if (foActive == 0) snprintf(v, sizeof(v), "on -- using site #1%s; site #2 is %s", foSiteConnected ? "" : " (not connected)", foSiteText[1].c_str());
    else snprintf(v, sizeof(v), "on -- using site #2 (BACKUP)%s; site #1 is checked every 5 min", foSiteConnected ? "" : " (not connected)");
    statusLine(F("Failover"), v);
  }
  { // v91
    bool bad = false;
    if (!secOn()) { snprintf(v, sizeof(v), "LEGACY -- nothing protected (//legacy,off once the other end runs Rev 91 / hub 3.62)"); bad = true; }
    else if (secSess.up) snprintf(v, sizeof(v), "SECURE, %s with a %s (epoch %u)%s", rsl_level_name(secSess.level),
                                  secPeerRole == RSL_ROLE_HUB ? "hub" : "box", (unsigned)secSess.epoch, secEncrypt ? "" : "  //encrypt,on to encrypt");
    else if (secLastFail[0]) { snprintf(v, sizeof(v), "not secured: %s", secLastFail); bad = true; }
    else snprintf(v, sizeof(v), "no session yet");
    if (bad) problem = true;
    statusLine(F("Security"), v);
  }
  if (peerLearned) {
    snprintf(v, sizeof(v), "following %s (learned from the serial link; configured %s)",
             peerIP.toString().c_str(), peerLearnedFrom.toString().c_str());
    statusLine(F("Remote address"), v);
  }

  if (alive) {
    statusLine(F("Remote device"), "connected");
  } else if (lastHeartbeatRxMs == 0) {
    statusLine(F("Remote device"), "NOT connected -- never heard from it");
    problem = true;
  } else {
    snprintf(v, sizeof(v), "NOT connected -- last heard %lu s ago", (now - lastHeartbeatRxMs) / 1000);
    statusLine(F("Remote device"), v);
    problem = true;
  }

  const char* a = udpChannelText(we & HEARS_AUDIO, known, peer & HEARS_AUDIO);
  statusLine(F("Audio channel"), a);
  if (strcmp(a, "working") != 0) problem = true;

  if (dcnClient.connected() && dcnAuthenticated && !dcnWaitingForAuth && ethernetLinkOk()) {
    char ka[100];
    serLiveText(SL_DCN, ka, sizeof(ka));   // v97
    snprintf(v, sizeof(v), "working (%s)", ka);
    statusLine(F("Serial channel"), v);
  } else {
    problem = true;
    if (!ethernetLinkOk()) statusLine(F("Serial channel"), "NOT working -- no Ethernet link");
    else if (dcnClient.connected()) statusLine(F("Serial channel"), "NOT working -- connected, password not accepted yet");
    else if (serLive[SL_DCN].lastTimeoutMs && now - serLive[SL_DCN].lastTimeoutMs < 300000UL) {
      snprintf(v, sizeof(v), "NOT working -- not connected (went silent %lu s ago, redialing)", (now - serLive[SL_DCN].lastTimeoutMs) / 1000);
      statusLine(F("Serial channel"), v);
    } else statusLine(F("Serial channel"), "NOT working -- not connected");
  }

  if (ser2Enabled) {   // v87
    if (!ser2Uart()) statusLine(F("Serial channel 2"), "NOT working -- no UART serves it (//serialroute,2 or //serialports,2)");
    else if (!ethernetLinkOk()) statusLine(F("Serial channel 2"), "NOT working -- no Ethernet link");
    else if (!ser2Up) statusLine(F("Serial channel 2"), "NOT working -- not connected to the hub's serial2_port");
    else if ((peerCaps & HB_CAP_SER2) && known && !(peer & HEARS_SER2)) statusLine(F("Serial channel 2"), "connected here, the hub doesn't show it yet");
    else {
      char ka[100];
      serLiveText(SL_SER2, ka, sizeof(ka));   // v97
      snprintf(v, sizeof(v), "working (%s)", ka);
      statusLine(F("Serial channel 2"), v);
    }
  }

  const char* g = udpChannelText(we & HEARS_GPIO, known, peer & HEARS_GPIO);
  statusLine(F("GPIO channel"), g);
  if (strcmp(g, "working") != 0) problem = true;

  // v82: address check -- see printAddressCheck().
  if (printAddressCheck(false)) problem = true;
  {
    char up[24];
    fmtUptime(up, sizeof(up), now);
    snprintf(v, sizeof(v), "%s  (started by %s)", up, resetReasonText(bootResetReason));
    statusLine(F("Up"), v);
  }

  if (problem) Con.println(F("  //status,detail shows each direction; //linktest checks everything step by step."));
  Con.println(F("--------------"));
}

// v82: compares where the far site's packets really come from with where
// this board sends, and reports this site's public address as the far side
// sees it. Returns true if it printed a warning. detail = also print the
// informational lines (//status,detail and //report).
bool printAddressCheck(bool detail) {
  char v[140];
  bool warned = false;
  bool fresh = isLinkAlive();
  if (fresh && peerAddrInfoValid && myPublicIP != IPAddress(0, 0, 0, 0)) {
    snprintf(v, sizeof(v), "%s  (as the remote sees it)", myPublicIP.toString().c_str());
    statusLine(F("This site's public"), v);
  }
  if (fresh && hbFromIP != IPAddress(0, 0, 0, 0) && peerIP != IPAddress(0, 0, 0, 0) && hbFromIP != peerIP) {
    snprintf(v, sizeof(v), "WARNING: the remote's packets come from %s, but this board sends to %s",
             hbFromIP.toString().c_str(), peerIP.toString().c_str());
    Con.print(F("  "));
    Con.println(v);
    if (peerHost.length() > 0) {
      Con.println(F("           The remote's DNS name may be out of date -- check its dynamic DNS updater,"));
      Con.println(F("           or use //remoteip with the address above."));
    } else {
      Con.print(F("           The remote's public address has probably changed -- //remoteip,"));
      Con.println(hbFromIP);
    }
    warned = true;
  }
  if (detail && fresh && hbFromPort != 0 && hbFromPort != heartbeatUdpPort) {
    snprintf(v, sizeof(v), "  Note: the remote's router changes its source ports (%u arrives as %u); the remote site needs port forwards.",
             (unsigned)heartbeatUdpPort, (unsigned)hbFromPort);
    Con.println(v);
  }
  if (detail && fresh && peerFwVersion > 0) {
    snprintf(v, sizeof(v), "  Remote firmware: v%u", (unsigned)peerFwVersion);
    Con.println(v);
  } else if (detail && fresh) {
    Con.println(F("  Remote firmware: older than v82 (it doesn't report the address check)"));
  }
  return warned;
}

void printLinkStatus() {
  bool eth = ethernetLinkOk();
  uint8_t we = weHearFlags();
  bool known = peerHearsKnown();
  uint8_t peer = peerHearsFlags;
  bool dcnOk = dcnClient.connected() && dcnAuthenticated && !dcnWaitingForAuth;

  Con.println(F("--- Link status ---"));
  Con.print(F("  This board   "));
  Con.print(Ethernet.localIP());
  Con.println(eth ? F("  (Ethernet up)") : F("  (Ethernet DOWN)"));
  Con.print(F("  Remote site  "));
  printRemoteShort();
  Con.println();
  printAddressCheck(true); // v82
  Con.println(F("  Channel      Port       Receiving from peer  Peer receiving us"));
  linkRow("Heartbeat", "UDP", heartbeatUdpPort, we & HEARS_HEARTBEAT, known, peer & HEARS_HEARTBEAT);
  linkRow("Audio", "UDP", audioUdpPort, we & HEARS_AUDIO, known, peer & HEARS_AUDIO);
  linkRow("GPIO", "UDP", gpioUdpPort, we & HEARS_GPIO, known, peer & HEARS_GPIO);
  char dcnHead[40];
  snprintf(dcnHead, sizeof(dcnHead), "  %-12s TCP %-6u ", "DCN serial", (unsigned)dcnLocalPort);
  Con.print(dcnHead);
  printDcnShort();
  Con.println();
  if (dcnOk && secOn()) {   // v97
    char ka[100];
    serLiveText(SL_DCN, ka, sizeof(ka));
    Con.print(F("               "));
    Con.println(ka);
  }
  if (serLive[SL_DCN].timeouts || serLive[SL_SER2].timeouts)
    Con.printf("               serial links closed for silence since boot: channel 1 %lu, channel 2 %lu\n",
               (unsigned long)serLive[SL_DCN].timeouts, (unsigned long)serLive[SL_SER2].timeouts);

  // ---- hints, most basic first ----
  bool allGood = true;
  if (!eth) {
    Con.println(F("  > Ethernet link is down -- check the cable and switch port."));
    Con.println(F("-------------------"));
    return;
  }
  if (gwUnreachable) {
    IPAddress hop = nextHopToPeer();
    Con.print(F("  > No answer from "));
    Con.print(hop == peerIP ? F("the remote board ") : F("the gateway "));
    Con.print(hop);
    Con.println(F(", so nothing can be sent to the remote site."));
    Con.println(F("    Check this board's IP address, netmask and gateway against the router at this"));
    Con.println(F("    site (//net), or run //setup. Traffic is retried every 10 s."));
    Con.println(F("-------------------"));
    return;
  }
  if (peerIP == IPAddress(0, 0, 0, 0)) {
    if (peerHost.length() > 0) {
      Con.println(F("  > The remote hostname hasn't resolved yet -- check the name and the DNS server (//dns)."));
    } else {
      Con.println(F("  > No remote site address is set -- run //setup."));
    }
    Con.println(F("-------------------"));
    return;
  }

  const char* names[3] = { "heartbeat", "audio", "GPIO" };
  const uint8_t bits[3] = { HEARS_HEARTBEAT, HEARS_AUDIO, HEARS_GPIO };
  const uint16_t ports[3] = { heartbeatUdpPort, audioUdpPort, gpioUdpPort };

  if (we == 0) {
    allGood = false;
    Con.println(F("  > Nothing is arriving from the peer. Check that it is powered and online, that its"));
    Con.println(F("    remote address points at THIS site's public address, that UDP ports are forwarded"));
    Con.println(F("    to this board on THIS site's router, and that this site isn't behind CGNAT"));
    Con.println(F("    (router WAN address 100.64-100.127.x.x, or different from whatismyip.com)."));
  } else {
    for (int i = 0; i < 3; i++) {
      if (!(we & bits[i])) {
        allGood = false;
        char h[128];
        snprintf(h, sizeof(h), "  > Not receiving %s from the peer -- check UDP %u is forwarded on THIS site's router",
                 names[i], (unsigned)ports[i]);
        Con.println(h);
        Con.println(F("    and that both boards use the same port number."));
      }
    }
  }

  if (known) {
    for (int i = 0; i < 3; i++) {
      if (!(peer & bits[i])) {
        allGood = false;
        char h[128];
        snprintf(h, sizeof(h), "  > The peer isn't receiving our %s -- check UDP %u is forwarded on the PEER site's router.",
                 names[i], (unsigned)ports[i]);
        Con.println(h);
      }
    }
  } else {
    allGood = false;
    if (!(we & HEARS_HEARTBEAT)) {
      Con.println(F("  > The peer-side column needs the peer's heartbeat to reach this board."));
    } else {
      Con.println(F("  > The peer's firmware is older than v72, so it doesn't report what it receives."));
    }
  }

  if (!dcnOk) {
    allGood = false;
    char h[128];
    snprintf(h, sizeof(h), "  > DCN serial needs TCP %u forwarded to the board at EITHER site, and matching link",
             (unsigned)dcnLocalPort);
    Con.println(h);
    Con.println(F("    passwords (//net shows it). //console,on shows each connection attempt as a [DCN] line."));
    Con.println(F("    If a forward is set but unused, check the router's UPnP table for a port conflict."));
  }

  if (allGood) Con.println(F("  > All channels working in both directions."));
  Con.println(F("-------------------"));
}

// One-time report after boot, then a [LINK] line whenever a channel
// changes. Same printing rules as dcnEvent(): straight to Serial (so it
// shows regardless of //console), and never while //setup is asking.
void linkEvent(const __FlashStringHelper* what, bool nowOk) {
  if (!consoleOutputEnabled || setupStep != SETUP_NONE) return; // v73: //console,on only
  Con.print(F("[LINK] @"));
  Con.print(millis());
  Con.print(F("ms "));
  Con.print(what);
  Con.println(nowOk ? F(": yes") : F(": NO"));
}

void serviceLinkReport() {
  static uint8_t lastWe = 0;
  static uint8_t lastPeer = 0;
  static bool lastKnown = false;
  static bool lastEth = false;
  static unsigned long lastCheckMs = 0;

  unsigned long now = millis();
  if (!linkReportDone) {
    if (linkReportAtMs == 0 || (long)(now - linkReportAtMs) < 0) return;
    if (setupStep != SETUP_NONE) return; // wait until //setup is finished
    Con.print(F("\r\n"));
    printSimpleStatus();
    consolePrompt();
    Con.print(consoleLineBuf); // put back anything half-typed
    linkReportDone = true;
    lastWe = weHearFlags();
    lastKnown = peerHearsKnown();
    lastPeer = peerHearsFlags;
    lastEth = ethernetLinkOk();
    lastCheckMs = now;
    return;
  }
  if (now - lastCheckMs < 500) return;
  lastCheckMs = now;

  bool eth = ethernetLinkOk();
  if (eth != lastEth) {
    linkEvent(F("Ethernet link up"), eth);
    lastEth = eth;
  }
  uint8_t we = weHearFlags();
  uint8_t chg = we ^ lastWe;
  if (chg & HEARS_HEARTBEAT) linkEvent(F("Receiving heartbeat from peer"), we & HEARS_HEARTBEAT);
  if (chg & HEARS_AUDIO)     linkEvent(F("Receiving audio channel from peer"), we & HEARS_AUDIO);
  if (chg & HEARS_GPIO)      linkEvent(F("Receiving GPIO from peer"), we & HEARS_GPIO);
  lastWe = we;

  bool known = peerHearsKnown();
  if (known) {
    uint8_t peer = peerHearsFlags;
    uint8_t pchg = lastKnown ? (peer ^ lastPeer) : 0; // don't report a change on first knowing
    if (pchg & HEARS_HEARTBEAT) linkEvent(F("Peer receiving our heartbeat"), peer & HEARS_HEARTBEAT);
    if (pchg & HEARS_AUDIO)     linkEvent(F("Peer receiving our audio channel"), peer & HEARS_AUDIO);
    if (pchg & HEARS_GPIO)      linkEvent(F("Peer receiving our GPIO"), peer & HEARS_GPIO);
    lastPeer = peer;
  }
  lastKnown = known;
}

// ============================================================================
// DCN RS-485 <-> IP bridge (TCP, transparent passthrough, password-gated)
//
// This is a TRANSPARENT byte-level bridge: whatever ASCII comes in on the
// local RS-485 bus goes out over the TCP connection to the peer, and
// whatever arrives from the peer gets written out the local RS-485 bus,
// byte for byte. It does NOT parse DCN frames, filter by address, or
// interpret commands — see the address-filter hook below for where that
// would go once you're ready to add it.
//
// Connection handling: since both ends run identical firmware, this side
// will accept an inbound connection if the peer connects first, or
// initiate an outbound connection itself if nothing's connected after a
// backoff interval — whichever happens first. If the link drops, it
// reconnects the same way. Only one active connection is kept.
//
// Auth handshake, matching the spec exactly: whichever side DIALS OUT
// sends its locally-configured password immediately upon connecting.
// Whichever side ACCEPTS an inbound connection waits (with a timeout) for
// that password and compares it against its own locally-configured
// password before allowing any DCN bytes to cross the bridge. No password
// configured locally means this node refuses to participate at all, in
// either role — fail closed, not open.
// ============================================================================

// The UART on IO17/IO18 runs at the baud of the channel it serves (v87).
uint32_t uart1Baud() { return ch1HasUart() ? dcnBaud : ser2Baud; }

void setupDcnUart() {
  // v87: the next-generation board's second UART, channel 2 (IO40 RX, IO39 TX).
  if (uartCount >= 2) {
    Ser2Serial.setTxBufferSize(1024);
    Ser2Serial.begin(ser2Baud, SERIAL_8N1, PIN_SER2_RX, PIN_SER2_TX);
  }
  // v74: transmit buffer so a 128-byte burst is queued in RAM instead of
  // waiting on the 128-byte hardware FIFO. Must be set before begin().
  DcnSerial.setTxBufferSize(1024);
  DcnSerial.begin(uart1Baud(), SERIAL_8N1, PIN_DCN_IN, PIN_DCN_OUT);
  rs485HwActive = false;
  if (rs485HwDir) {
    // UART RS-485 half-duplex mode: the UART drives its RTS line -- routed
    // to PIN_485_DIR -- high while transmitting and low afterwards.
    // VERIFY ON A SCOPE before making this the default: PIN_485_DIR must be
    // high exactly while bytes are on the bus, matching the SN75176 DE/RE.
    bool ok = DcnSerial.setPins(PIN_DCN_IN, PIN_DCN_OUT, -1, PIN_485_DIR) &&
              DcnSerial.setMode(UART_MODE_RS485_HALF_DUPLEX);
    if (ok) {
      rs485HwActive = true;
      Log.println(F("RS-485: UART hardware direction control ON"));
    } else {
      Log.println(F("RS-485: hardware direction mode failed to start -- using firmware control"));
      DcnSerial.setMode(UART_MODE_UART);
      pinMode(PIN_485_DIR, OUTPUT);
      digitalWrite(PIN_485_DIR, LOW);
    }
  }
}

void resetDcnAuthState() {
  dcnAuthenticated = false;
  dcnWaitingForAuth = false;
  dcnAuthRxBuf = "";
}

// v72: DCN connection events print straight to Serial with a [DCN] tag, so
// they show regardless of //console, //diag and //instrumentation. They're
// rare (connect, disconnect, auth result, rate-limited failures), so they
// don't flood the console. Skipped while //setup is asking a question so
// they can't print over the prompt.
void dcnEvent(const char* fmt, ...) {
  // v73: ordinary background logging -- shown only with //console,on.
  // (//status and //net summarise the DCN state on demand.)
  if (!consoleOutputEnabled || setupStep != SETUP_NONE) return;
  char buf[160];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  Con.print(F("[DCN] @"));
  Con.print(millis());
  Con.print(F("ms "));
  Con.println(buf);
}

// Retry interval: the normal //reconnectinterval, doubled per consecutive
// failure, capped at DCN_DIAL_BACKOFF_MAX_MS.
unsigned long dcnDialIntervalMs() {
  unsigned long iv = dcnReconnectIntervalMs;
  for (uint32_t i = 0; i < dcnDialFailures && iv < DCN_DIAL_BACKOFF_MAX_MS; i++) iv *= 2;
  return iv > DCN_DIAL_BACKOFF_MAX_MS ? DCN_DIAL_BACKOFF_MAX_MS : iv;
}

// Start dialing at the normal pace again, from the next pass.
void dcnDialSoon() {
  dcnDialFailures = 0;
  dcnDialNow = true;
}

// v82: TCP keepalive on the DCN link. A connection whose far end has gone
// (power cut, the far site's address changed, a router dropped its state)
// otherwise looks connected until something is written to it. The W5500
// sends a keepalive after DCN_KEEPALIVE_UNITS x 5 s of silence and closes
// the socket if it gets no answer (after its TCP retries, up to about two
// minutes); the board then redials. Register Sn_KPALVTR (0x2F), W5500 only;
// the Ethernet library has no API for it, so it's written directly.
// v87: //dcnkeepalive sets the interval (5 s units; 10 s before v87).
void tcpEnableKeepalive(EthernetClient &c) {
  if (W5100.getChip() != 55) return;
  uint8_t sock = c.getSocketNumber();
  if (sock >= MAX_SOCK_NUM) return;
  uint8_t units = (uint8_t)max(1, min(255, (dcnKaSec + 4) / 5));
  SPI.beginTransaction(SPI_ETHERNET_SETTINGS);
  W5100.write((uint16_t)(0x1000 + sock * 0x100 + 0x2F), units);
  SPI.endTransaction();
}
void dcnEnableKeepalive() { tcpEnableKeepalive(dcnClient); }

void dcnStartSession(bool weDialed) {
  dcnEnableKeepalive();
  serLiveReset(SL_DCN);   // v97
  dcnParserReset(DCN_DIR_NET); // v80: no half-frame carried over from an old connection
  dcnWasConnected = true;
  dcnWeDialed = weDialed;
  dcnSessionStartMs = millis();
  dcnSessionToNet = 0;
  dcnSessionFromNet = 0;
}

// ============================================================================
// STALE-CONNECTION RECOVERY (v86)
//
// The DCN link is one TCP connection. If it dies on one end only (that board
// rebooted or was reflashed, a router dropped its state, an address changed),
// the other end can go on believing it's connected. Before v86 a board in that
// state stopped listening (the Ethernet library only reopens its listening
// socket from available(), which wasn't called while connected) and stopped
// dialing, so the other board's dials were refused until something finally
// wrote to the dead connection -- the link could stay down for an hour.
//
// Two independent fixes, either of which clears it:
//  1. dcnCheckStale(): each heartbeat carries HEARS_DCN, "my serial link is
//     up". If this board is connected but the remote (v86+) has said it is
//     NOT for DCN_STALE_MS, the connection is dead: close it and redial.
//  2. serviceDcnCandidate(): keep listening while connected. A new inbound
//     connection that sends the correct password replaces the current one
//     (a board that rebooted just reconnects). A wrong password or none
//     within DCN_AUTH_TIMEOUT_MS is closed and the current link is untouched.
// ============================================================================
bool dcnLinkUp() {
  return dcnClient.connected() && dcnAuthenticated && !dcnWaitingForAuth;
}

// Closes a connection without waiting long for the far end to answer.
void dcnCloseQuick(EthernetClient &c) {
  c.setConnectionTimeout(200);
  c.stop();
}

void dcnCheckStale() {
  unsigned long now = millis();
  bool peerSaysDown = dcnAuthenticated && peerFwVersion >= 86 && peerHearsKnown() &&
                      !(peerHearsFlags & HEARS_DCN) && (now - dcnSessionStartMs) > DCN_STALE_GRACE_MS;
  if (!peerSaysDown) {
    dcnPeerDownSinceMs = 0;
    return;
  }
  if (dcnPeerDownSinceMs == 0) {
    dcnPeerDownSinceMs = now;
    return;
  }
  if (now - dcnPeerDownSinceMs < DCN_STALE_MS) return;
  dcnPeerDownSinceMs = 0;
  dcnStaleDrops++;
  dcnEvent("the remote has reported its serial link NOT connected for %lus while this end shows it connected -- stale connection, closing and redialing",
           DCN_STALE_MS / 1000);
  dcnCloseQuick(dcnClient);
  dcnDialSoon();
}

void dcnCandidateReject(const char* why) {
  dcnEvent("new inbound connection from %s %s -- closed, current link kept",
           dcnCandidate.remoteIP().toString().c_str(), why);
  dcnCloseQuick(dcnCandidate);
  dcnCandidateActive = false;
  dcnCandidateBuf = "";
}

void serviceDcnCandidate() {
  if (!dcnServer) return;
  unsigned long now = millis();
  if (dcnCandidateActive) {
    if (!dcnCandidate.connected()) {
      dcnCandidate.stop();
      dcnCandidateActive = false;
      dcnCandidateBuf = "";
      return;
    }
    if (secOn()) {   // v91: a call arriving while connected -- check its handshake
      int rc = secHsService(candHs, dcnCandidate);
      if (rc == 0) return;
      if (rc < 0) { dcnCandidateReject(secLastFail); return; }
      if (foConfigured() && candHs.key_idx == 1 && foActive == 0 && foSiteConnected) {
        dcnCandidateReject("is site #2 and site #1 is connected");
        return;
      }
      // Both boxes called each other at once: the box with the lower ID keeps
      // its own call and the other takes it, so they settle on one connection.
      if (dcnWeDialed && candHs.hello.role == RSL_ROLE_BOX && millis() - dcnSessionStartMs < 5000 &&
          memcmp(macAddress, candHs.hello.boxid, 6) < 0) {
        dcnCandidateReject("called at the same moment we did -- keeping our call (lower box ID)");
        return;
      }
      dcnEvent("new inbound connection from %s (secure handshake passed) replaces the current one from %s",
               dcnCandidate.remoteIP().toString().c_str(), dcnClient.remoteIP().toString().c_str());
      dcnCloseQuick(dcnClient);
      dcnClient = dcnCandidate;
      dcnCandidateActive = false;
      dcnCandidateBuf = "";
      resetDcnAuthState();
      foAdoptCaller(candHs.key_idx, dcnClient.remoteIP());
      dcnHs = candHs;
      secInstall(candHs);
      dcnAuthenticated = true;
      dcnStartSession(false);
      dcnReplaced++;
      dcnDialFailures = 0;
      learnPeerAddress(dcnClient.remoteIP());
      return;
    }
    while (dcnCandidate.available()) {
      char c = dcnCandidate.read();
      if (c == '\n' || c == '\r') {
        if (dcnCandidateBuf.length() == 0) continue;
        if (dcnCandidateBuf != dcnPassword) {
          dcnCandidateReject("sent a wrong password");
          return;
        }
        if (foConfigured() && foActive == 0 && foSiteConnected && dcnCandidate.remoteIP() == foSiteIp[1]) {
          dcnCandidateReject("is site #2 and site #1 is connected"); // v90: failover
          return;
        }
        dcnEvent("new inbound connection from %s (password accepted) replaces the current one from %s",
                 dcnCandidate.remoteIP().toString().c_str(), dcnClient.remoteIP().toString().c_str());
        dcnCloseQuick(dcnClient);
        dcnClient = dcnCandidate;
        dcnCandidateActive = false;
        dcnCandidateBuf = "";
        resetDcnAuthState();
        dcnAuthenticated = true;
        dcnStartSession(false);
        dcnReplaced++;
        dcnDialFailures = 0;
        learnPeerAddress(dcnClient.remoteIP());
        return; // anything after the password line stays in the socket for the bridge
      }
      dcnCandidateBuf += c;
      if (dcnCandidateBuf.length() > 96) {
        dcnCandidateReject("sent an oversized password line");
        return;
      }
    }
    if (now - dcnCandidateStartMs > DCN_AUTH_TIMEOUT_MS) dcnCandidateReject("sent no password in time");
    return;
  }
  if (now - dcnLastListenCheckMs < DCN_LISTEN_CHECK_MS) return;
  dcnLastListenCheckMs = now;
  // available() also reopens the listening socket when there isn't one.
  EthernetClient inc = dcnServer->available();
  if (!inc) return;
  if (inc.getSocketNumber() == dcnClient.getSocketNumber()) return; // the current link with data waiting
  dcnCandidate = inc;
  dcnCandidateActive = true;
  dcnCandidateStartMs = now;
  dcnCandidateBuf = "";
  if (secOn()) secHsBeginResp(candHs);   // v91
  dcnEvent("new inbound connection from %s:%u while connected -- checking its password",
           dcnCandidate.remoteIP().toString().c_str(), (unsigned)dcnCandidate.remotePort());
}

void serviceDcnConnection() {
  if (dcnClient.connected()) {
    if (dcnWaitingForAuth) {
      serviceDcnAuthWait();
    } else {
      dcnCheckStale();        // v86
      serviceDcnCandidate();  // v86
    }
    return;
  }
  dcnPeerDownSinceMs = 0;

  // Connection just went away -- say how it ended before clearing state.
  if (dcnWasConnected) {
    unsigned long lasted = millis() - dcnSessionStartMs;
    dcnEvent("connection closed after %lums (we %s, %s) -- this connection: %lu bytes to peer, %lu from peer",
             lasted, dcnWeDialed ? "dialed out" : "accepted",
             dcnAuthenticated ? "authenticated" : "NOT authenticated",
             (unsigned long)dcnSessionToNet, (unsigned long)dcnSessionFromNet);
    if (secOn() && dcnWeDialed && dcnHs.state == RSL_HS_WAIT_ACCEPT) {
      secLastWasOldPeer = true;
      secLastFail = "the other end closed the connection right after our HELLO -- it's probably Rev 90 or roip-hub 3.61 (upgrade it, or //legacy,on here for now)";
      secLastFailMs = millis();
      dcnEvent("  %s", secLastFail);
    } else if (!secOn() && dcnWeDialed && lasted < DCN_AUTH_TIMEOUT_MS + 1000 && dcnSessionToNet == 0 && dcnSessionFromNet == 0) {
      dcnEvent("  closed right after we sent our password -- the peer most likely rejected it; check //setpassword matches on both boards");
    }
    dcnWasConnected = false;
  }

  // Link dropped or never existed — make sure state doesn't carry over
  // into whatever connection comes next.
  if (dcnClient) {
    dcnClient.stop();
  }
  resetDcnAuthState();

  if (dcnPassword.length() == 0) {
    // Fail closed: no local password configured, don't participate as
    // either side of a connection.
    return;
  }

  if (!dcnServer) return; // shouldn't happen (setup() always starts it), but defensive

  // v86: a new connection was arriving while the old one closed -- carry on
  // checking its password as the normal accepted connection.
  if (dcnCandidateActive) {
    dcnCandidateActive = false;
    if (dcnCandidate.connected()) {
      dcnClient = dcnCandidate;
      dcnWaitingForAuth = true;
      dcnAuthWaitStartMs = dcnCandidateStartMs;
      dcnAuthRxBuf = dcnCandidateBuf;
      dcnCandidateBuf = "";
      dcnHs = candHs;   // v91: carry on with its handshake
      dcnStartSession(false);
      return;
    }
    dcnCandidateBuf = "";
  }

  // Prefer accepting an inbound connection if the peer beat us to it.
  EthernetClient incoming = dcnServer->available();
  if (incoming) {
    dcnClient = incoming;
    dcnWaitingForAuth = true;
    dcnAuthWaitStartMs = millis();
    dcnAuthRxBuf = "";
    if (secOn()) secHsBeginResp(dcnHs);   // v91
    dcnStartSession(false);
    dcnEvent(secOn() ? "accepted inbound connection from %s:%u on TCP %u, secure handshake" : "accepted inbound connection from %s:%u on TCP %u, waiting for its password",
             dcnClient.remoteIP().toString().c_str(), (unsigned)dcnClient.remotePort(), (unsigned)dcnLocalPort);
    return;
  }

  // Otherwise, try to connect out — but only if a remote IP has actually
  // been configured, not on every loop iteration, and only if there's a
  // physical link at all. EthernetClient::connect() doesn't check link
  // status itself -- with no cable, it still runs the full ARP/TCP
  // handshake attempt at the socket level and blocks for several
  // seconds waiting on a response that can never arrive. Left
  // unguarded, that stalls the entire loop() (LEDs included) roughly
  // back-to-back, since by the time a blocked connect() call finally
  // returns, the reconnect interval has already elapsed too.
  static bool loggedNoPeer = false;
  if (peerIP == IPAddress(0, 0, 0, 0)) {
    if (!loggedNoPeer) {
      dcnEvent("not dialing out: no remote address yet (//remoteip, or waiting on its DNS lookup); still listening on TCP %u",
               (unsigned)dcnLocalPort);
      loggedNoPeer = true;
    }
    return;
  }
  loggedNoPeer = false;
  if (Ethernet.linkStatus() != LinkON) {
    return;
  }
  if (setupStep != SETUP_NONE) return;                  // keep //setup responsive
  if (!netSendAllowed()) return;                        // v74: gateway not answering -- dialing would only block
  if (dcnDialFailures > 0 && audioPathBusy()) return;   // a failing dial would cut into the audio
  unsigned long now = millis();
  if (dcnDialNow || now - lastDcnConnectAttemptMs >= dcnDialIntervalMs()) {
    dcnDialNow = false;
    lastDcnConnectAttemptMs = now;
    if (foTries < 255) foTries++; // v90: failover counts dial attempts on the active site
    unsigned long t0 = millis();
    dcnClient.setConnectionTimeout(DCN_DIAL_TIMEOUT_MS);
    int rc = dcnClient.connect(peerIP, (uint16_t)(dcnRemotePort + foPortOfs));
    unsigned long dt = millis() - t0; // connect() blocks loop() -- worth knowing for how long
    if (rc == 1) {
      dcnDialFailures = 0;
      dcnStartSession(true);
      if (secOn()) {
        // v91: secure handshake in place of the password line
        dcnEvent("dialed %s:%u -- connected in %lums (after %lu failed attempt(s)), secure handshake with the site #%u key",
                 peerIP.toString().c_str(), (unsigned)(dcnRemotePort + foPortOfs), dt, (unsigned long)dcnDialFailures, (unsigned)(foActive + 1));
        secHsBeginInit(dcnHs, dcnClient, foActive, foActive == 1 ? RSL_F_BACKUP : 0);
        dcnWaitingForAuth = true;
        dcnAuthWaitStartMs = millis();
        dcnAuthenticated = false;
      } else {
        dcnEvent("dialed %s:%u -- connected in %lums (after %lu failed attempt(s)), sending password (LEGACY)",
                 peerIP.toString().c_str(), (unsigned)(dcnRemotePort + foPortOfs), dt, (unsigned long)dcnDialFailures);
        dcnClient.print(dcnPassword);
        dcnClient.print("\n");
        // The dialing side self-authenticates once it's sent its
        // credentials -- only the accepting side validates.
        dcnAuthenticated = true;
      }
    } else {
      dcnDialFailures++;
      if (dcnDialFailures == 1 || (now - dcnLastDialFailLogMs) >= DCN_DIAL_FAIL_LOG_INTERVAL_MS) {
        dcnLastDialFailLogMs = now;
        dcnEvent("dial %s:%u failed (code %d, %lums) -- %lu in a row, next try in %lus; still listening on TCP %u",
                 peerIP.toString().c_str(), (unsigned)dcnRemotePort, rc, dt,
                 (unsigned long)dcnDialFailures, dcnDialIntervalMs() / 1000, (unsigned)dcnLocalPort);
      }
    }
  }
}

// v84: the remote dialed in and its password was accepted, so `from` is the
// remote's real address. Follow it if it differs from what's configured.
void learnPeerAddress(IPAddress from) {
  if (from == IPAddress(0, 0, 0, 0) || from == peerIP) return;
  // v90: failover -- the other configured site dialed in and our password was
  // accepted (the two sites share a password): that site is now the active one.
  uint8_t other = foActive ^ 1;
  if (foConfigured() && foSiteIp[other] == from) {
    if (other == 1 && foSiteConnected) {
      // Site #1 is connected -- stay on it (site #2 is only a backup).
      dcnEvent("site #2 (%s) dialed in while site #1 is connected -- closed, staying on site #1", from.toString().c_str());
      dcnCloseQuick(dcnClient);
      resetDcnAuthState();
      return;
    }
    foActive = other;
    dcnPassword = foSitePass(other);
    IPAddress a;
    if (a.fromString(foSiteText[other])) peerHost = "";
    else peerHost = foSiteText[other];
    peerIP = from;
    peerLearned = false;
    for (int i = 0; i < 3; i++) learnedPort[i] = 0;
    foTries = 0;
    foSiteSinceMs = millis();
    foTargetHbMs = 0;
    foLastProbeMs = millis();
    foSwitches++;
    foLastSwitchMs = millis();
    foLastSwitchWhy = "that site dialed in";
    char line[120];
    snprintf(line, sizeof(line), "[FAILOVER] Remote site #%u (%s) dialed in -- now using it",
             (unsigned)(other + 1), from.toString().c_str());
    consoleAsyncLine(line);
    return;
  }
  if (!peerLearned) peerLearnedFrom = peerIP;
  IPAddress old = peerIP;
  peerIP = from;
  peerLearned = true;
  for (int i = 0; i < 3; i++) learnedPort[i] = 0;
  faultLogAdd(FAULT_PEER_ADDR, (uint32_t)from, nullptr);
  char line[160];
  snprintf(line, sizeof(line), "[LINK] The remote dialed in from %s (password accepted) -- now sending there instead of %s",
           from.toString().c_str(), old.toString().c_str());
  consoleAsyncLine(line);
  consoleAsyncLine(peerHost.length() > 0
      ? "       Its DNS name gives the old address; check the remote's dynamic DNS updater."
      : "       Update //remoteip to keep this after a reboot.");
}

// ============================================================================
// FAILOVER (v90) -- see the notes at the failover settings near the top.
// ============================================================================
bool foConfigured() { return foEnabled && foSiteText[1].length() > 0; }

// Password for a site: site #2 uses site #1's unless //setpassword2 was given.
String foSitePass(uint8_t site) {
  if (site == 1 && foPass[1].length() > 0) return foPass[1];
  return foPass[0];
}

// The active site answers: its heartbeats arrive (audio works), or the serial
// link to it has been up, password accepted, for FO_STABLE_MS.
bool foActiveConnected() {
  unsigned long now = millis();
  bool hb = foTargetHbMs != 0 && (now - foTargetHbMs) < peerHbTimeoutMs();
  bool dcn = dcnLinkUp() && (now - dcnSessionStartMs) >= FO_STABLE_MS;
  return hb || dcn;
}

// Point everything (audio, heartbeat, GPIO, serial links) at a site.
// adopt: an already-connected, password-sent serial connection to keep.
void foApplySite(uint8_t site, const char* why, EthernetClient* adopt) {
  bool changed = (site != foActive);
  foActive = site;
  foPortOfs = (site == 1 && foSite2Port) ? (int)foSite2Port - (int)dcnRemotePort : 0;   // v91
  dcnPassword = foSitePass(site);
  secReset();   // v91: the old site's session is no use to the new one
  IPAddress a;
  if (a.fromString(foSiteText[site])) {
    peerHost = "";
    peerIP = a;
    foSiteIp[site] = a;
  } else {
    peerHost = foSiteText[site];
    peerIP = foSiteIp[site];                 // last known address, 0.0.0.0 if never looked up
    dnsEverResolved = (peerIP != IPAddress(0, 0, 0, 0));
    dnsResolveNow = true;                    // refresh it on the next pass
  }
  // A different remote: forget what the old one told us.
  peerLearned = false;
  for (int i = 0; i < 3; i++) learnedPort[i] = 0;
  lastHeartbeatRxMs = 0;
  foTargetHbMs = 0;
  peerCaps = 0;
  peerHbIntervalMs = peerGpioRefreshMs = peerAudioKaMs = 0;
  lowTrafficArmedMs = 0;
  peerFwVersion = 0;
  peerHearsValid = false;
  peerAddrInfoValid = false;
  if (dcnCandidateActive) {
    dcnCloseQuick(dcnCandidate);
    dcnCandidateActive = false;
    dcnCandidateBuf = "";
  }
  if (dcnClient.connected() || dcnClient) dcnCloseQuick(dcnClient);
  resetDcnAuthState();
  if (ser2Up || ser2Client.connected()) ser2Close("remote site changed (failover)");
  if (adopt) {
    dcnClient = *adopt;
    dcnAuthenticated = true;
    dcnStartSession(true);
    dcnDialFailures = 0;
    if (secOn()) { dcnHs = probeHs; secInstall(probeHs); }   // v91: the check's handshake is the session
  } else {
    dcnDialSoon();
  }
  foTries = 0;
  foSiteSinceMs = millis();
  foSiteConnected = false;
  if (changed) {
    foSwitches++;
    foLastSwitchMs = millis();
    foLastSwitchWhy = why;
    faultLogAdd(FAULT_PEER_ADDR, (uint32_t)peerIP, nullptr);
    char line[160];
    snprintf(line, sizeof(line), "[FAILOVER] Now using remote site #%u (%s) -- %s",
             (unsigned)(site + 1), foSiteText[site].c_str(), why);
    consoleAsyncLine(line);
  }
}

// While connected to site #2: dial site #1's serial port with password #1.
// Accepted and still open after FO_PROBE_HOLD_MS -> site #1 is back.
void serviceFailoverProbe(unsigned long now) {
  if (foProbeActive && secOn()) {   // v91: a full handshake with site #1's key
    if (!foProbe.connected() && !foProbe.available()) {
      foProbe.stop();
      foProbeActive = false;
      dcnEvent("failover check: site #1 closed the connection during the handshake -- staying on site #2");
      return;
    }
    int rc = secHsService(probeHs, foProbe);
    if (rc == 0) return;
    if (rc < 0) {
      dcnCloseQuick(foProbe);
      foProbeActive = false;
      dcnEvent("failover check: site #1 answered but the handshake failed (%s) -- staying on site #2", secLastFail);
      return;
    }
    // passed: switch at a quiet moment (no COR or PTT), keeping this connection
    if (probeHsQuietWaitMs == 0) probeHsQuietWaitMs = now;
    if (audioPathBusy() && now - probeHsQuietWaitMs < 20000) return;
    probeHsQuietWaitMs = 0;
    foProbeActive = false;
    foApplySite(0, "site #1 is back (handshake passed)", &foProbe);
    return;
  }
  if (foProbeActive) {
    if (!foProbe.connected()) {
      foProbe.stop();
      foProbeActive = false;
      dcnEvent("failover check: site #1 closed the connection (password not accepted?) -- staying on site #2");
      return;
    }
    if (now - foProbeStartMs >= FO_PROBE_HOLD_MS) {
      foProbeActive = false;
      foApplySite(0, "site #1 is back", &foProbe);   // keep this connection as the serial link
    }
    return;
  }
  if (now - foLastProbeMs < FO_PROBE_INTERVAL_MS) return;
  // Each check briefly blocks (DNS lookup, up to a 500 ms dial): not while
  // audio is flowing, //setup is asking, or the gateway isn't answering.
  if (audioPathBusy() || consoleSetupActive() || !netSendAllowed()) return;
  foLastProbeMs = now;
  IPAddress ip;
  if (!ip.fromString(foSiteText[0])) {
    DNSClient dns;
    dns.begin(Ethernet.dnsServerIP());
    if (dns.getHostByName(foSiteText[0].c_str(), ip, DNS_TIMEOUT_MS) != 1 || ip == IPAddress(0, 0, 0, 0)) {
      dcnEvent("failover check: can't look up site #1 (%s) -- staying on site #2", foSiteText[0].c_str());
      return;
    }
    foSiteIp[0] = ip;
  }
  if (ip == IPAddress(0, 0, 0, 0)) return;
  foProbe.setConnectionTimeout(DCN_DIAL_TIMEOUT_MS);
  if (foProbe.connect(ip, dcnRemotePort) != 1) {
    foProbe.stop();
    dcnEvent("failover check: site #1 (%s) still not answering -- staying on site #2", ip.toString().c_str());
    return;
  }
  if (secOn()) {   // v91
    secHsBeginInit(probeHs, foProbe, 0, 0);
    probeHsQuietWaitMs = 0;
    foProbeActive = true;
    foProbeStartMs = now;
    dcnEvent("failover check: site #1 (%s) answered -- secure handshake with the site #1 key", ip.toString().c_str());
    return;
  }
  foProbe.print(foSitePass(0));
  foProbe.print("\n");
  foProbeActive = true;
  foProbeStartMs = now;
  dcnEvent("failover check: site #1 (%s) answered, password sent -- confirming", ip.toString().c_str());
}

void serviceFailover() {
  unsigned long now = millis();
  if (!foConfigured()) {
    if (foProbeActive) { foProbe.stop(); foProbeActive = false; }
    foTries = 0;
    foSiteSinceMs = now;
    return;
  }
  if (foSiteSinceMs == 0) foSiteSinceMs = now;
  if (!ethernetLinkOk()) {          // our own network is down -- switching wouldn't help
    foSiteSinceMs = now;
    foTries = 0;
    return;
  }
  if (foActiveConnected()) {
    foTries = 0;
    foSiteSinceMs = now;
    if (!foSiteConnected) {
      foSiteConnected = true;
      if (foActive == 1) foLastProbeMs = now;   // first check of site #1 in 5 minutes
      char line[120];
      snprintf(line, sizeof(line), "[FAILOVER] Connected to remote site #%u (%s)",
               (unsigned)(foActive + 1), foSiteText[foActive].c_str());
      consoleAsyncLine(line);
    }
    if (foActive == 1) serviceFailoverProbe(now);
    return;
  }
  if (foSiteConnected) {
    foSiteConnected = false;
    foSiteSinceMs = now;            // fresh attempt period on the site that just dropped
    foTries = 0;
    char line[120];
    snprintf(line, sizeof(line), "[FAILOVER] Lost remote site #%u -- retrying it, then site #%u",
             (unsigned)(foActive + 1), (unsigned)((foActive ^ 1) + 1));
    consoleAsyncLine(line);
  }
  if (foProbeActive) { foProbe.stop(); foProbeActive = false; }
  // A serial connection that's still proving itself gets its 5 s.
  if (dcnClient.connected() && (now - dcnSessionStartMs) < FO_STABLE_MS) return;
  if (foTries >= foTriesPerSite) {
    char why[64];
    snprintf(why, sizeof(why), "site #%u didn't connect after %u tries", (unsigned)(foActive + 1), (unsigned)foTries);
    static char whyKeep[64];
    strncpy(whyKeep, why, sizeof(whyKeep) - 1);
    foApplySite(foActive ^ 1, whyKeep, nullptr);
  } else if (now - foSiteSinceMs >= FO_MAX_SITE_MS) {
    foApplySite(foActive ^ 1, foActive == 0 ? "site #1 not reachable for 90 s" : "site #2 not reachable for 90 s", nullptr);
  }
}

void printFailoverStatus() {
  unsigned long now = millis();
  Con.println(F("--- Failover ---"));
  if (foSite2Port) Con.printf("  Site #2 ports:   serial %u (others at the same offset, %+d)\n", (unsigned)foSite2Port, (int)foSite2Port - (int)dcnRemotePort);
  Con.print(F("  Failover:        "));
  Con.print(foEnabled ? F("ON") : F("off"));
  if (foEnabled && foSiteText[1].length() == 0) Con.print(F("  (no site #2 set -- //remoteip2)"));
  Con.println();
  for (uint8_t i = 0; i < 2; i++) {
    Con.print(i == 0 ? F("  Site #1:         ") : F("  Site #2:         "));
    if (foSiteText[i].length() == 0) { Con.println(F("(not set)")); continue; }
    Con.print(foSiteText[i]);
    IPAddress a;
    if (!a.fromString(foSiteText[i])) {
      Con.print(F("  ("));
      if (foSiteIp[i] == IPAddress(0, 0, 0, 0)) Con.print(F("not looked up yet")); else Con.print(foSiteIp[i]);
      Con.print(F(")"));
    }
    if (i == 1) Con.print(foPass[1].length() ? F("  password: own") : F("  password: same as site #1"));
    Con.println();
  }
  Con.print(F("  Using:           site #"));
  Con.print(foActive + 1);
  if (!foConfigured()) Con.println(F(""));
  else if (foSiteConnected) Con.println(F(", connected"));
  else {
    Con.print(F(", NOT connected -- "));
    Con.print(foTries);
    Con.print(F(" of "));
    Con.print(foTriesPerSite);
    Con.print(F(" tries, "));
    Con.print((now - foSiteSinceMs) / 1000);
    Con.println(F(" s on this site"));
  }
  Con.print(F("  Tries per site:  "));
  Con.print(foTriesPerSite);
  Con.println(F("  (//failover,tries,n)"));
  if (foConfigured() && foActive == 1 && foSiteConnected) {
    unsigned long since = now - foLastProbeMs;
    Con.print(F("  Next site #1 check in "));
    Con.print(since >= FO_PROBE_INTERVAL_MS ? 0 : (FO_PROBE_INTERVAL_MS - since) / 1000);
    Con.println(F(" s (//failover,check = now)"));
  }
  Con.print(F("  Switches:        "));
  Con.print(foSwitches);
  if (foSwitches > 0) {
    Con.print(F(", last "));
    Con.print((now - foLastSwitchMs) / 1000);
    Con.print(F(" s ago: "));
    Con.print(foLastSwitchWhy);
  }
  Con.println();
}

// v91: the secure handshake on dcnClient, either role.
void serviceDcnSecureHandshake() {
  int rc = secHsService(dcnHs, dcnClient);
  if (rc == 0) return;
  if (rc < 0) {
    dcnEvent("secure handshake with %s failed (%s): %s", dcnClient.remoteIP().toString().c_str(),
             dcnHs.initiator ? "we called" : "it called", secLastFail);
    dcnCloseQuick(dcnClient);
    resetDcnAuthState();
    return;
  }
  // a site #2 call while site #1 is connected: refuse it (site #2 is only a backup)
  if (!dcnHs.initiator && foConfigured() && dcnHs.key_idx == 1 && foActive == 0 && foSiteConnected) {
    dcnEvent("site #2 (%s) called while site #1 is connected -- closed, staying on site #1", dcnClient.remoteIP().toString().c_str());
    dcnCloseQuick(dcnClient);
    resetDcnAuthState();
    return;
  }
  if (!dcnHs.initiator) foAdoptCaller(dcnHs.key_idx, dcnClient.remoteIP());
  secInstall(dcnHs);
  serLiveReset(SL_DCN);   // v97: keepalive timing starts with the session
  dcnAuthenticated = true;
  dcnWaitingForAuth = false;
  dcnEvent("secure link up with %s: %s, %s (fw %d), epoch %u -- bridging RS-485 <-> network",
           dcnClient.remoteIP().toString().c_str(), rsl_level_name(dcnHs.level),
           dcnHs.peer_role == RSL_ROLE_HUB ? "hub" : "box", dcnHs.peer_fw, (unsigned)dcnHs.epoch);
  if (!dcnHs.initiator) learnPeerAddress(dcnClient.remoteIP()); // v84
}

// v91: a site called in with its own key. Make it the active site without
// closing anything (the session just made uses that key).
void foAdoptCaller(int site, IPAddress from) {
  if (!foConfigured() || site == foActive) return;
  foActive = site;
  foPortOfs = (site == 1 && foSite2Port) ? (int)foSite2Port - (int)dcnRemotePort : 0;
  dcnPassword = foSitePass(site);
  IPAddress a;
  if (a.fromString(foSiteText[site])) peerHost = "";
  else peerHost = foSiteText[site];
  foSiteIp[site] = from;
  peerIP = from;
  peerLearned = false;
  for (int i = 0; i < 3; i++) learnedPort[i] = 0;
  foTries = 0;
  foSiteSinceMs = millis();
  foTargetHbMs = 0;
  foLastProbeMs = millis();
  foSwitches++;
  foLastSwitchMs = millis();
  foLastSwitchWhy = "that site called in";
  if (ser2Up || ser2Client.connected() || ser2Handshaking) ser2Close("remote site changed (it called in)");
  char line[120];
  snprintf(line, sizeof(line), "[FAILOVER] Remote site #%u (%s) called in with its key -- now using it",
           (unsigned)(site + 1), from.toString().c_str());
  consoleAsyncLine(line);
}

void serviceDcnAuthWait() {
  if (secOn()) { serviceDcnSecureHandshake(); return; }   // v91
  if (millis() - dcnAuthWaitStartMs > DCN_AUTH_TIMEOUT_MS) {
    dcnEvent("auth timeout: %s connected but sent no password within %lums, dropping",
             dcnClient.remoteIP().toString().c_str(), (unsigned long)DCN_AUTH_TIMEOUT_MS);
    dcnClient.stop();
    resetDcnAuthState();
    return;
  }

  while (dcnClient.available()) {
    char c = dcnClient.read();
    if (c == '\n' || c == '\r') {
      if (dcnAuthRxBuf.length() > 0) {
        if (dcnAuthRxBuf == dcnPassword) {
          dcnAuthenticated = true;
          dcnWaitingForAuth = false;
          dcnEvent("peer password accepted, link authenticated -- bridging RS-485 <-> %s",
                   dcnClient.remoteIP().toString().c_str());
          learnPeerAddress(dcnClient.remoteIP()); // v84
        } else {
          // Lengths only -- never print either password.
          dcnEvent("peer password REJECTED (received %u chars, ours is %u) -- check //setpassword on both boards; dropping",
                   (unsigned)dcnAuthRxBuf.length(), (unsigned)dcnPassword.length());
          dcnClient.stop();
          resetDcnAuthState();
        }
        return;
      }
    } else {
      dcnAuthRxBuf += c;
      if (dcnAuthRxBuf.length() > 96) { // guard against a runaway/garbage sender
        dcnEvent("oversized auth line from %s, dropping", dcnClient.remoteIP().toString().c_str());
        dcnClient.stop();
        resetDcnAuthState();
        return;
      }
    }
  }
}

// ============================================================================
// //ping -- ICMP ECHO (v80)
//
// //ping                 pings 8.8.8.8, 4 requests
// //ping,<ip or name>    pings that address (a name is looked up first)
// //ping,<host>,<n>      n requests, 1-20
// //ping,stop            ends a ping early
//
// Non-blocking: one request goes out per second and loop() only polls the
// W5500 for the answer, so audio, DCN and the console keep running while a
// ping is in progress. Results print as they arrive, then a summary that
// says what the result means (internet OK / gateway not answering / no route
// beyond the gateway).
//
// The Ethernet library has no ICMP support, so this opens one of the
// W5500's 8 hardware sockets directly in IP-raw mode (protocol 1 = ICMP)
// for the duration of the ping, then closes it. It takes the highest-
// numbered free socket; the library allocates from 0 upward and skips any
// socket that isn't CLOSED, so the two don't collide. The W5500 does its own
// ARP for the next hop (the gateway, for an internet address), and reports
// an ARP failure as a send timeout -- that's how "gateway not answering" is
// told apart from "no reply from the internet".
//
// Built against Ethernet 2.0.2's utility/w5100.h (W5100.readSnSR,
// writeSnMR/PROTO/TTL/DIPR, execCmdSn, SBASE/RBASE/SMASK/SSIZE). Those are
// library internals, not a public API -- recheck if the library is updated.
// ============================================================================

// Prints a line that arrives on its own (not as the reply to a command just
// typed): clears the prompt line, prints, then redraws the prompt and
// whatever was half-typed. Silent while //setup is asking questions.
void consoleAsyncLine(const char* text) {
  if (setupStep != SETUP_NONE) return;
  if (pingQuiet) return; // v82: a //linktest ping in progress (its results are reported by //linktest)
  Con.print(F("\r\x1B[K"));
  Con.println(text);
  consolePrompt();
  Con.print(consoleLineBuf);
}

uint16_t icmpChecksum(const uint8_t* d, int n) {
  uint32_t sum = 0;
  for (int i = 0; i + 1 < n; i += 2) sum += ((uint32_t)d[i] << 8) | d[i + 1];
  if (n & 1) sum += (uint32_t)d[n - 1] << 8;
  while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
  return (uint16_t)(~sum);
}

// --- raw W5500 access. Each helper is one SPI transaction and calls no
// Ethernet library function inside it (the ESP32 SPI lock isn't recursive).

void wizWriteTx(uint8_t s, uint16_t ptr, const uint8_t* data, uint16_t len) {
  uint16_t off = ptr & W5100.SMASK;
  uint16_t base = W5100.SBASE(s);
  if (off + len <= W5100.SSIZE) {
    W5100.write(base + off, data, len);
  } else {
    uint16_t first = W5100.SSIZE - off;
    W5100.write(base + off, data, first);
    W5100.write(base, data + first, len - first);
  }
}

void wizReadRx(uint8_t s, uint16_t ptr, uint8_t* dst, uint16_t len) {
  uint16_t off = ptr & W5100.SMASK;
  uint16_t base = W5100.RBASE(s);
  if (off + len <= W5100.SSIZE) {
    W5100.read(base + off, dst, len);
  } else {
    uint16_t first = W5100.SSIZE - off;
    W5100.read(base + off, dst, first);
    W5100.read(base, dst + first, len - first);
  }
}

uint16_t wizRxSize(uint8_t s) {
  uint16_t a = 0, b = 1;
  for (int i = 0; i < 4 && a != b; i++) { // 16-bit register read twice until stable, as the library does
    a = W5100.readSnRX_RSR(s);
    b = W5100.readSnRX_RSR(s);
  }
  return a;
}

uint8_t pingOpenSocket() {
  uint8_t found = 0xFF;
  SPI.beginTransaction(SPI_ETHERNET_SETTINGS);
  for (int s = MAX_SOCK_NUM - 1; s >= 0; s--) {
    if (W5100.readSnSR(s) == SnSR::CLOSED) { found = (uint8_t)s; break; }
  }
  if (found != 0xFF) {
    W5100.writeSnMR(found, SnMR::IPRAW);
    W5100.writeSnPROTO(found, 1); // ICMP
    W5100.writeSnTTL(found, 64);
    W5100.writeSnIR(found, 0xFF);
    W5100.execCmdSn(found, Sock_OPEN);
    if (W5100.readSnSR(found) != SnSR::IPRAW) {
      W5100.execCmdSn(found, Sock_CLOSE);
      found = 0xFF;
    }
  }
  SPI.endTransaction();
  return found;
}

void pingCloseSocket() {
  if (pingSock == 0xFF) return;
  SPI.beginTransaction(SPI_ETHERNET_SETTINGS);
  W5100.execCmdSn(pingSock, Sock_CLOSE);
  W5100.writeSnIR(pingSock, 0xFF);
  SPI.endTransaction();
  pingSock = 0xFF;
}

void pingSendProbe() {
  uint8_t pkt[8 + PING_DATA_BYTES];
  pkt[0] = 8;     // echo request
  pkt[1] = 0;
  pkt[2] = pkt[3] = 0;
  pkt[4] = PING_ID >> 8;
  pkt[5] = PING_ID & 0xFF;
  pkt[6] = pingSeq >> 8;
  pkt[7] = pingSeq & 0xFF;
  for (int i = 0; i < PING_DATA_BYTES; i++) pkt[8 + i] = 'a' + (i % 23);
  uint16_t ck = icmpChecksum(pkt, sizeof(pkt));
  pkt[2] = ck >> 8;
  pkt[3] = ck & 0xFF;
  uint8_t ip[4] = { pingTarget[0], pingTarget[1], pingTarget[2], pingTarget[3] };

  SPI.beginTransaction(SPI_ETHERNET_SETTINGS);
  W5100.writeSnDIPR(pingSock, ip);
  uint16_t ptr = W5100.readSnTX_WR(pingSock);
  wizWriteTx(pingSock, ptr, pkt, sizeof(pkt));
  W5100.writeSnTX_WR(pingSock, ptr + sizeof(pkt));
  W5100.writeSnIR(pingSock, SnIR::SEND_OK | SnIR::TIMEOUT);
  W5100.execCmdSn(pingSock, Sock_SEND);
  SPI.endTransaction();
}

// Returns SEND_OK / TIMEOUT bits that are set (and clears them).
uint8_t pingReadSendResult() {
  SPI.beginTransaction(SPI_ETHERNET_SETTINGS);
  uint8_t ir = W5100.readSnIR(pingSock) & (SnIR::SEND_OK | SnIR::TIMEOUT);
  if (ir) W5100.writeSnIR(pingSock, ir);
  SPI.endTransaction();
  return ir;
}

// Takes one received packet off the socket. In IP-raw mode the W5500 puts a
// 6-byte header in front of each packet (source IP, length) and strips the
// IP header, so `icmp` is the ICMP message itself. Returns its length
// (truncated to maxLen), or -1 if nothing is waiting.
int pingReadPacket(uint8_t* srcIp, uint8_t* icmp, int maxLen) {
  int result = -1;
  SPI.beginTransaction(SPI_ETHERNET_SETTINGS);
  uint16_t rsr = wizRxSize(pingSock);
  if (rsr >= 6) {
    uint16_t ptr = W5100.readSnRX_RD(pingSock);
    uint8_t head[6];
    wizReadRx(pingSock, ptr, head, 6);
    uint16_t plen = ((uint16_t)head[4] << 8) | head[5];
    if (plen + 6 > rsr) {
      ptr += rsr; // inconsistent length -- throw away everything waiting
    } else {
      uint16_t take = plen < (uint16_t)maxLen ? plen : (uint16_t)maxLen;
      wizReadRx(pingSock, ptr + 6, icmp, take);
      memcpy(srcIp, head, 4);
      ptr += 6 + plen;
      result = take;
    }
    W5100.writeSnRX_RD(pingSock, ptr);
    W5100.execCmdSn(pingSock, Sock_RECV);
  }
  SPI.endTransaction();
  return result;
}

bool pingTargetIsLocal() {
  uint32_t me = (uint32_t)Ethernet.localIP();
  uint32_t mask = (uint32_t)Ethernet.subnetMask();
  return (me & mask) == ((uint32_t)pingTarget & mask);
}

// Starts a ping. Messages print through Con (so a DCN NETPING gets them in
// its reply). Returns false, having said why, if it couldn't start.
bool netPingStart(String host, int count, bool fromDcn, int dcnDir, int dcnTo) {
  if (pingState != PING_IDLE) {
    Con.println(F("Refused: a ping is already running (//ping,stop to end it)."));
    return false;
  }
  if (!ethernetLinkOk()) {
    Con.println(F("Refused: no Ethernet link -- check the cable."));
    return false;
  }
  IPAddress target;
  if (!target.fromString(host)) {
    String name = extractHostname(host);
    if (name.length() == 0) {
      Con.print(F("Refused: not a valid IP address or hostname: "));
      Con.println(host);
      return false;
    }
    DNSClient dns;
    dns.begin(Ethernet.dnsServerIP());
    int rc = dns.getHostByName(name.c_str(), target, DNS_TIMEOUT_MS); // blocks briefly
    if (rc != 1 || target == IPAddress(0, 0, 0, 0)) {
      Con.print(F("Refused: DNS lookup of "));
      Con.print(name);
      Con.print(F(" failed (code "));
      Con.print(rc);
      Con.print(F(", DNS server "));
      Con.print(Ethernet.dnsServerIP());
      Con.println(F(") -- try //ping,8.8.8.8 to test without DNS."));
      return false;
    }
    host = name;
  }
  pingTarget = target;
  pingSock = pingOpenSocket();
  if (pingSock == 0xFF) {
    Con.println(F("Refused: no free W5500 socket for the ping -- try again in a moment."));
    return false;
  }
  pingName = host;
  pingCount = (uint8_t)count;
  pingSent = pingRecv = pingArpFails = pingUnreach = 0;
  pingRttMin = 0xFFFFFFFF;
  pingRttMax = pingRttSum = 0;
  pingFromDcn = fromDcn;
  pingDcnDir = dcnDir;
  pingDcnTo = dcnTo;
  pingNextMs = millis();
  pingState = PING_GAP;

  if (pingQuiet) return true; // v82: //linktest reports the result itself
  Con.print(F("Pinging "));
  Con.print(pingName);
  if (pingName != pingTarget.toString()) {
    Con.print(F(" ("));
    Con.print(pingTarget);
    Con.print(F(")"));
  }
  if (pingTargetIsLocal()) {
    Con.print(F(" on this network"));
  } else {
    Con.print(F(" via gateway "));
    Con.print(Ethernet.gatewayIP());
  }
  Con.print(F(", "));
  Con.print(pingCount);
  Con.println(pingCount == 1 ? F(" request. //ping,stop ends it early.") : F(" requests 1 s apart. //ping,stop ends it early."));
  return true;
}

void pingProbeDone() {
  pingState = PING_GAP;
  pingNextMs = (pingSent >= pingCount) ? millis() : pingSendMs + PING_INTERVAL_MS;
}

void netPingFinish(bool stopped) {
  pingCloseSocket();
  pingState = PING_IDLE;
  char line[160];
  uint32_t avg = pingRecv ? pingRttSum / pingRecv : 0;
  unsigned lossPct = pingSent ? (unsigned)(((pingSent - pingRecv) * 100UL) / pingSent) : 0;
  if (pingRecv > 0) {
    snprintf(line, sizeof(line), "--- %s: %u sent, %u received, %u%% loss, round trip min/avg/max %lu/%lu/%lu ms%s ---",
             pingName.c_str(), pingSent, pingRecv, lossPct,
             (unsigned long)pingRttMin, (unsigned long)avg, (unsigned long)pingRttMax, stopped ? " (stopped)" : "");
  } else {
    snprintf(line, sizeof(line), "--- %s: %u sent, 0 received, 100%% loss%s ---",
             pingName.c_str(), pingSent, stopped ? " (stopped)" : "");
  }
  consoleAsyncLine(line);

  char verdict[180];
  if (pingRecv > 0) {
    snprintf(verdict, sizeof(verdict), "%s", pingTargetIsLocal() ? "Result: reachable on the local network."
                                                                 : "Result: internet connectivity OK.");
  } else if (pingSent == 0) {
    snprintf(verdict, sizeof(verdict), "Result: nothing was sent.");
  } else if (pingArpFails == pingSent) {
    snprintf(verdict, sizeof(verdict), "Result: %s %s doesn't answer on the LAN -- check this board's IP, netmask and gateway (//net) and the cable/switch.",
             pingTargetIsLocal() ? "the address" : "the gateway",
             pingTargetIsLocal() ? pingTarget.toString().c_str() : Ethernet.gatewayIP().toString().c_str());
  } else if (pingUnreach > 0) {
    snprintf(verdict, sizeof(verdict), "Result: the router reports no route -- check the router's internet (WAN) connection.");
  } else if (pingTargetIsLocal()) {
    snprintf(verdict, sizeof(verdict), "Result: no replies -- the device answered ARP but not ping (it may block ping).");
  } else {
    snprintf(verdict, sizeof(verdict), "Result: no replies. The gateway answered, so this LAN is fine; the problem is past the router (WAN/ISP), or the target blocks ping.");
  }
  consoleAsyncLine(verdict);

  if (pingFromDcn) {
    char p[96];
    snprintf(p, sizeof(p), "NETPING," DCN_BOARD_TYPE ",%s,%u,%u,%lu,%s",
             pingTarget.toString().c_str(), pingSent, pingRecv, (unsigned long)avg, pingRecv ? "OK" : "FAIL");
    dcnReply(pingDcnDir, pingDcnTo, String(p));
  }
}

void netPingStop() {
  if (pingState == PING_IDLE) return;
  netPingFinish(true);
}

void serviceNetPing() {
  if (pingState == PING_IDLE) return;
  unsigned long now = millis();
  char line[120];

  if (pingState == PING_GAP) {
    if ((long)(now - pingNextMs) < 0) return;
    if (pingSent >= pingCount) { netPingFinish(false); return; }
    if (!ethernetLinkOk()) {
      consoleAsyncLine("Ethernet link lost -- ping stopped.");
      netPingFinish(true);
      return;
    }
    pingSeq++;
    pingSendMs = now;
    pingSent++;
    pingSendProbe();
    pingState = PING_SEND_WAIT;
    return;
  }

  if (pingState == PING_SEND_WAIT) {
    uint8_t ir = pingReadSendResult();
    if (ir & SnIR::SEND_OK) {
      pingState = PING_REPLY_WAIT;
    } else if ((ir & SnIR::TIMEOUT) || now - pingSendMs > PING_SEND_TIMEOUT_MS) {
      pingArpFails++;
      IPAddress hop = pingTargetIsLocal() ? pingTarget : Ethernet.gatewayIP();
      snprintf(line, sizeof(line), "Request %u: no ARP answer from %s%s",
               pingSeq, pingTargetIsLocal() ? "" : "the gateway ", hop.toString().c_str());
      consoleAsyncLine(line);
      pingProbeDone();
    }
    return;
  }

  // PING_REPLY_WAIT: look through whatever has arrived (at most a few per pass).
  for (int k = 0; k < 4; k++) {
    uint8_t src[4];
    uint8_t icmp[64];
    int n = pingReadPacket(src, icmp, sizeof(icmp));
    if (n < 0) break;
    if (n < 8) continue;
    IPAddress from(src[0], src[1], src[2], src[3]);
    uint16_t id = ((uint16_t)icmp[4] << 8) | icmp[5];
    uint16_t seq = ((uint16_t)icmp[6] << 8) | icmp[7];
    if (icmp[0] == 0 && id == PING_ID && seq == pingSeq && from == pingTarget) {
      uint32_t rtt = now - pingSendMs;
      pingRecv++;
      pingRttSum += rtt;
      if (rtt < pingRttMin) pingRttMin = rtt;
      if (rtt > pingRttMax) pingRttMax = rtt;
      if (rtt == 0) snprintf(line, sizeof(line), "Reply from %s: seq=%u time<1 ms", from.toString().c_str(), seq);
      else snprintf(line, sizeof(line), "Reply from %s: seq=%u time=%lu ms", from.toString().c_str(), seq, (unsigned long)rtt);
      consoleAsyncLine(line);
      pingProbeDone();
      return;
    }
    if ((icmp[0] == 3 || icmp[0] == 11) && n >= 8 + 20 + 8) {
      // Error message: carries our original IP header + first 8 bytes of our request.
      int inner = 8 + (icmp[8] & 0x0F) * 4;
      if (n >= inner + 8) {
        uint16_t iid = ((uint16_t)icmp[inner + 4] << 8) | icmp[inner + 5];
        uint16_t iseq = ((uint16_t)icmp[inner + 6] << 8) | icmp[inner + 7];
        if (iid == PING_ID && iseq == pingSeq) {
          pingUnreach++;
          snprintf(line, sizeof(line), "Request %u: %s from %s (code %u)", pingSeq,
                   icmp[0] == 3 ? "destination unreachable" : "TTL expired", from.toString().c_str(), icmp[1]);
          consoleAsyncLine(line);
          pingProbeDone();
          return;
        }
      }
    }
    // anything else (someone else's ICMP) is ignored
  }
  if (now - pingSendMs > PING_REPLY_TIMEOUT_MS) {
    snprintf(line, sizeof(line), "Request %u: timed out", pingSeq);
    consoleAsyncLine(line);
    pingProbeDone();
  }
}

// ============================================================================
// DCN COMMAND PROCESSOR (v80)
//
// DCN frame format (same as the rest of the SRS/ARGUS family):
//     /FFTT:PAYLOAD:XX<CR><LF>
//     FF = sender's address, TT = destination address (2 decimal digits each),
//     PAYLOAD = COMMAND[,field,field...]
//
// With //setaddr,nn set (1-99), both directions of the bridge -- the local
// RS-485 bus and the network peer -- are watched for frames whose TT is nn.
// Those frames are taken out of the stream (not forwarded) and executed
// here; the reply goes back the way the frame came, addressed to FF:
//     /nnFF:COMMAND,ROIP1,...:XX
// Everything else passes through unchanged. Only a frame's first 6
// characters ("/FFTT:") are held while the address is checked, then
// released at once if it isn't ours, so the bridge stays transparent.
// //setaddr,0 (default) turns all of this off: v79 behaviour exactly.
//
// So a controller on EITHER bus can command EITHER board: give the two
// boards different addresses.
//
// Commands:
//   PING                 /nnFF:PING,ROIP1,<MAC>,ONLINE:XX
//   ROLLCALL             same, after nn x 200 ms (bus discovery, family standard)
//   STATUS               /nnFF:STATUS,ROIP1,eth,peer,audio,serial,gpio,ptt,cor,in1,in2,out1,out2:XX
//                        (each 1 or 0; audio/gpio = working in both directions)
//   NETPING[,host[,n]]   ICMP ping (default 8.8.8.8, 4): replies NETPING,ROIP1,STARTED,<ip>
//                        then NETPING,ROIP1,<ip>,<sent>,<received>,<avg ms>,OK|FAIL
//   anything else        run as the console command //<payload> if it is on the
//                        allowed list below -- e.g. /0025:RXLEVEL,60:XX = //rxlevel,60.
//                        Reply: <CMD>,ROIP1,OK|ERR,<first line of the console reply>
//
// SECURITY: nothing on the RS-485 bus is authenticated, so only commands on
// DCN_ALLOWED_CMDS run. Everything that changes addressing, ports, the link
// password, the RS-485 setup, or reboots/erases the board (and //net, which
// prints the link password) is refused with ERR,NOT ALLOWED and logged on the
// USB console.
//
// A frame can also be typed by hand in a terminal on the bus: the address
// check waits up to 1.5 s for "/FFTT:" and the frame up to 3 s between
// characters. There's no line editing -- a backspace becomes part of it.
// ============================================================================


bool dcnCmdAllowed(const String &cmdLower) {
  for (size_t i = 0; i < sizeof(DCN_ALLOWED_CMDS) / sizeof(DCN_ALLOWED_CMDS[0]); i++) {
    if (cmdLower == DCN_ALLOWED_CMDS[i]) return true;
  }
  return false;
}

void dcnParserReset(int dir) {
  dcnpState[dir] = DCNP_IDLE;
  dcnpLen[dir] = 0;
  dcnpSwallowLf[dir] = false;
}

String dcnUuid() {
  char u[13];
  snprintf(u, sizeof(u), "%02X%02X%02X%02X%02X%02X",
           macAddress[0], macAddress[1], macAddress[2], macAddress[3], macAddress[4], macAddress[5]);
  return String(u);
}

// Writes bytes to the local RS-485 bus (bridged traffic and replies).
void dcnBusWrite(const uint8_t* buf, int len) {
  if (len <= 0) return;
  if (!ch1HasUart()) return; // v87: //serialroute,2 -- the UART is channel 2's
  if (rs485HwActive) {
    // v74: the UART switches PIN_485_DIR itself -- just queue the bytes.
    DcnSerial.write(buf, len);
  } else {
    digitalWrite(PIN_485_DIR, HIGH);      // switch transceiver to transmit
    unsigned long dcnFlushT0 = millis();
    DcnSerial.write(buf, len);
    DcnSerial.flush();                    // block until UART TX FIFO is empty
    unsigned long dcnFlushDt = millis() - dcnFlushT0;
    if (instrumentationEnabled && dcnFlushDt > 20) {
      Log.print(F("[DIAG] DcnSerial.write()+flush() (net->serial) took "));
      Log.print(dcnFlushDt);
      Log.print(F("ms for "));
      Log.print(len);
      Log.println(F(" bytes"));
    }
    delayMicroseconds(DCN_TX_SETTLE_US);  // margin before releasing the bus
    digitalWrite(PIN_485_DIR, LOW);       // back to receive
  }
  dcnBytesFromNet += len;
  dcnSessionFromNet += len;
  brCount(BR_DCN, false, (uint32_t)len, BR_TCP_HDR);
  dcnLastActivityMs = millis();
  dcnMonitorAppend(dcnMonitorNetToLocal, DCN_MONITOR_BUF_SIZE, buf, len);
  if (instrumentationEnabled) {
    Log.print(F("[DIAG] DCN net->local "));
    Log.print(len);
    Log.print(rs485HwActive ? F(" bytes (hw direction) @") : F(" bytes @"));
    Log.println(dcnLastActivityMs);
  }
}

// Writes bytes to the network peer over the DCN TCP link (caller checks it's up).
void dcnNetWrite(const uint8_t* buf, int len) {
  if (len <= 0) return;
  // dcnClient.write() is a TCP write -- it can block if the send window fills.
  unsigned long dcnWriteT0 = millis();
  size_t written = secOn() ? secTcpWrite(dcnClient, secSess, RSL_CH_DCN, buf, len)   // v91: sealed records
                           : dcnClient.write(buf, len);
  if (written > 0) brCount(BR_DCN, true, (uint32_t)written, BR_TCP_HDR);
  unsigned long dcnWriteDt = millis() - dcnWriteT0;
  dcnBytesToNet += written;
  dcnSessionToNet += written;
  if ((int)written < len) {
    dcnEvent("TCP write to peer sent only %u of %d bytes", (unsigned)written, len);
  }
  if (instrumentationEnabled && dcnWriteDt > 20) {
    Log.print(F("[DIAG] dcnClient.write() (serial->net) took "));
    Log.print(dcnWriteDt);
    Log.print(F("ms for "));
    Log.print(len);
    Log.println(F(" bytes"));
  }
  dcnLastActivityMs = millis();
  dcnMonitorAppend(dcnMonitorLocalToNet, DCN_MONITOR_BUF_SIZE, buf, len);
  if (instrumentationEnabled) {
    Log.print(F("[DIAG] DCN local->net "));
    Log.print(len);
    Log.print(F(" bytes @"));
    Log.println(dcnLastActivityMs);
  }
}

// ============================================================================
// SERIAL CHANNEL 2 (v87) -- see the notes with its settings near the top.
// ============================================================================
bool ch1HasUart() { return uartCount >= 2 || uartRoute != 2; }
HardwareSerial* ser2Uart() {
  if (uartCount >= 2) return &Ser2Serial;
  return uartRoute == 2 ? &DcnSerial : nullptr;
}

void ser2Event(const char* fmt, ...) {
  if (!consoleOutputEnabled || setupStep != SETUP_NONE) return;
  char buf[160];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  Con.print(F("[SER2] @"));
  Con.print(millis());
  Con.print(F("ms "));
  Con.println(buf);
}

// Writes to the channel-2 UART. On a Rev 1 board routed to channel 2 that's
// the RS-485 UART, so the direction pin is handled the same way as channel 1.
void ser2UartWrite(const uint8_t* buf, int len) {
  HardwareSerial* u = ser2Uart();
  if (!u || len <= 0) return;
  if (u == &DcnSerial && !rs485HwActive) {
    digitalWrite(PIN_485_DIR, HIGH);
    DcnSerial.write(buf, len);
    DcnSerial.flush();
    delayMicroseconds(DCN_TX_SETTLE_US);
    digitalWrite(PIN_485_DIR, LOW);
  } else {
    u->write(buf, len);
  }
}

void ser2Close(const char* why) {
  if (ser2Up || ser2WasUp) {
    ser2Event("link to %s:%u closed (%s) after %lus -- %lu bytes to it, %lu from it",
              peerIP.toString().c_str(), (unsigned)ser2Port, why, (millis() - ser2SessionStartMs) / 1000,
              (unsigned long)ser2SessionToNet, (unsigned long)ser2SessionFromNet);
  }
  ser2Client.setConnectionTimeout(200);
  ser2Client.stop();
  ser2Up = false;
  ser2WasUp = false;
  ser2Handshaking = false;   // v91
  ser2Rx.have = 0;
  ser2PeerDownSinceMs = 0;
}

unsigned long ser2DialIntervalMs() {
  unsigned long iv = 5000;
  for (uint32_t i = 0; i < ser2DialFailures && iv < 30000; i++) iv *= 2;
  return iv > 30000 ? 30000 : iv;
}

const unsigned long SER2_STALE_GRACE_MS = 15000;
const unsigned long SER2_STALE_MS = 20000;

void serviceSerial2() {
  HardwareSerial* u = ser2Uart();
  if (!ser2Enabled || !u) {
    if (ser2Up || ser2Client.connected()) ser2Close("channel 2 turned off");
    return;
  }
  unsigned long now = millis();

  if (ser2Up && !ser2Client.connected()) {
    ser2Close(ser2SessionToNet + ser2SessionFromNet == 0 && now - ser2SessionStartMs < 4000
              ? "closed right after our password -- the hub most likely rejected it, or has no serial channel 2 (serial2_port)"
              : "the hub closed it");
  }

  // The hub (3.30+) says in its heartbeat whether it has our channel 2. If
  // it says no for a while but we think we're connected, the connection is
  // dead on its side: close and redial.
  if (ser2Up && (peerCaps & HB_CAP_SER2) && peerHearsKnown() && !(peerHearsFlags & HEARS_SER2) &&
      now - ser2SessionStartMs > SER2_STALE_GRACE_MS) {
    if (ser2PeerDownSinceMs == 0) ser2PeerDownSinceMs = now;
    else if (now - ser2PeerDownSinceMs > SER2_STALE_MS) {
      ser2Close("stale: the hub reports channel 2 not connected");
      ser2DialNow = true;
    }
  } else {
    ser2PeerDownSinceMs = 0;
  }

  if (!ser2Up) {
    // Nowhere to send it: keep the UART from backing up, and say so now and then.
    int waiting = u->available();
    if (waiting > 0) {
      while (u->available()) u->read();
      ser2Drops += waiting;
      if (now - ser2LastDropLogMs > 5000) {
        ser2LastDropLogMs = now;
        ser2Event("channel 2 data arriving but no link to the hub -- %d bytes dropped", waiting);
      }
    }
    if (ser2Handshaking) {   // v91: secure handshake on channel 2
      if (!ser2Client.connected() && !ser2Client.available()) {
        ser2Event("the hub closed channel 2 during the secure handshake -- roip-hub 3.61 or older? (needs 3.62, or //legacy,on)");
        ser2Close("closed during handshake");
        return;
      }
      int rc = secHsService(ser2Hs, ser2Client);
      if (rc < 0) { ser2Event("secure handshake failed: %s", secLastFail); ser2Close("handshake failed"); return; }
      if (rc == 0) return;
      rsl_sess_start(&ser2Sess, &secKey[ser2Hs.key_idx], ser2Hs.hs.ni, ser2Hs.hs.nr, ser2Hs.epoch, 1, ser2Hs.level);
      ser2Rx.have = 0;
      serLiveReset(SL_SER2);   // v97
      ser2Handshaking = false;
      ser2Up = true;
      ser2WasUp = true;
      ser2SessionStartMs = now;
      ser2SessionToNet = ser2SessionFromNet = 0;
      ser2PeerDownSinceMs = 0;
      ser2Event("secure link up (%s)", rsl_level_name(ser2Hs.level));
      return;
    }
    if (peerIP == IPAddress(0, 0, 0, 0) || Ethernet.linkStatus() != LinkON) return;
    if (dcnPassword.length() == 0) return;              // same password as channel 1; none = don't connect
    if (setupStep != SETUP_NONE || !netSendAllowed()) return;
    if (ser2DialFailures > 0 && audioPathBusy()) return; // a failing dial would cut into the audio
    if (!ser2DialNow && now - ser2LastDialMs < ser2DialIntervalMs()) return;
    ser2DialNow = false;
    ser2LastDialMs = now;
    unsigned long t0 = millis();
    ser2Client.setConnectionTimeout(DCN_DIAL_TIMEOUT_MS);
    int rc = ser2Client.connect(peerIP, (uint16_t)(ser2Port + foPortOfs));
    unsigned long dt = millis() - t0;
    if (rc == 1 && secOn()) {   // v91
      ser2Event("dialed %s:%u -- connected in %lums, secure handshake", peerIP.toString().c_str(), (unsigned)(ser2Port + foPortOfs), dt);
      ser2DialFailures = 0;
      tcpEnableKeepalive(ser2Client);
      secHsBeginInit(ser2Hs, ser2Client, foActive, foActive == 1 ? RSL_F_BACKUP : 0);
      ser2Handshaking = true;
    } else if (rc == 1) {
      ser2Event("dialed %s:%u -- connected in %lums, sending password (LEGACY)", peerIP.toString().c_str(), (unsigned)ser2Port, dt);
      ser2DialFailures = 0;
      tcpEnableKeepalive(ser2Client);
      ser2Client.print(dcnPassword);
      ser2Client.print("\n");
      ser2Up = true;
      ser2WasUp = true;
      ser2SessionStartMs = now;
      ser2SessionToNet = ser2SessionFromNet = 0;
      ser2PeerDownSinceMs = 0;
    } else {
      ser2DialFailures++;
      if (ser2DialFailures == 1 || ser2DialFailures % 10 == 0)
        ser2Event("dial %s:%u failed (code %d, %lums) -- %lu in a row; is serial2_port set on the hub?",
                  peerIP.toString().c_str(), (unsigned)ser2Port, rc, dt, (unsigned long)ser2DialFailures);
    }
    return;
  }

  // UART -> hub
  if (u->available()) {
    uint8_t buf[256];
    int len = 0;
    while (u->available() && len < (int)sizeof(buf)) buf[len++] = u->read();
    size_t w = secOn() ? secTcpWrite(ser2Client, ser2Sess, RSL_CH_SER2, buf, len) : ser2Client.write(buf, len);   // v91
    if (w > 0) brCount(BR_DCN, true, (uint32_t)w, BR_TCP_HDR);
    ser2BytesToNet += w;
    ser2SessionToNet += w;
    ser2LastActivityMs = millis();
  }
  // hub -> UART
  if (secOn()) {   // v91: sealed records
    if (ser2Client.available() && !secTcpRead(ser2Client, ser2Sess, ser2Rx, RSL_CH_SER2, ser2DeliverFromNet))
      ser2Close("a record failed its check");
    return;
  }
  if (ser2Client.available()) {
    uint8_t buf[256];
    int len = 0;
    while (ser2Client.available() && len < (int)sizeof(buf)) buf[len++] = ser2Client.read();
    brCount(BR_DCN, false, (uint32_t)len, BR_TCP_HDR);
    ser2UartWrite(buf, len);
    ser2BytesFromNet += len;
    ser2SessionFromNet += len;
    ser2LastActivityMs = millis();
  }
}

// v91: a verified channel-2 payload from the hub.
void ser2DeliverFromNet(const uint8_t* buf, int len) {
  brCount(BR_DCN, false, (uint32_t)len, BR_TCP_HDR);
  ser2UartWrite(buf, len);
  ser2BytesFromNet += len;
  ser2SessionFromNet += len;
  ser2LastActivityMs = millis();
}

// Sends /<self><to>:<payload>:XX back the way a frame came.
void dcnReply(int dir, int to, const String &payload) {
  char head[8];
  snprintf(head, sizeof(head), "/%02u%02d:", (unsigned)dcnSelfAddr, to);
  String f = String(head) + payload + ":XX\r\n";
  if (dir == DCN_DIR_BUS) {
    dcnBusWrite((const uint8_t*)f.c_str(), f.length());
  } else if (dcnClient.connected() && dcnAuthenticated) {
    dcnNetWrite((const uint8_t*)f.c_str(), f.length());
  }
}

// First non-empty line of a console reply, made safe for a DCN field:
// no ':' or ',' (they're delimiters), no control characters, <= 80 chars.
String dcnReplyText(const String &out) {
  String t = "";
  for (unsigned int i = 0; i < out.length() && t.length() < 80; i++) {
    char c = out.charAt(i);
    if (c == '\n' || c == '\r') {
      if (t.length() > 0) break;
      continue;
    }
    if (c == ':' || c == ',') c = ';';
    if (c < 32 || c > 126) continue;
    t += c;
  }
  t.trim();
  return t;
}

bool dcnReplyIsError(const String &text) {
  return text.startsWith("Refused") || text.startsWith("Usage") || text.startsWith("Unrecognized") ||
         text.startsWith("Replaced") || text.startsWith("No ");
}

// v99: send a hub command's reply in chunks ("CR" + id + chunk + flags + text)
void hubCmdSendReply(uint16_t id, const String &text, uint8_t flags) {
  int total = text.length(), pos = 0;
  uint8_t seq = 0;
  static uint8_t pkt[6 + HUBCMD_CHUNK];
  do {
    int n = total - pos;
    if (n > HUBCMD_CHUNK) n = HUBCMD_CHUNK;
    bool last = (pos + n >= total);
    pkt[0] = 'C'; pkt[1] = 'R';
    pkt[2] = (uint8_t)(id >> 8); pkt[3] = (uint8_t)(id & 0xFF);
    pkt[4] = seq++;
    pkt[5] = (uint8_t)(flags | (last ? HUBCMD_F_LAST : 0));
    if (n > 0) memcpy(pkt + 6, text.c_str() + pos, n);
    udpSendToPeer(heartbeatUdp, heartbeatUdpPort, pkt, 6 + n);
    pos += n;
  } while (pos < total && seq < 8);
}

bool hubCmdAllowed(const String &cmdLower) {
  if (dcnCmdAllowed(cmdLower)) return true;
  for (size_t i = 0; i < sizeof(HUB_EXTRA_CMDS) / sizeof(HUB_EXTRA_CMDS[0]); i++)
    if (cmdLower == HUB_EXTRA_CMDS[i]) return true;
  return false;
}

// v99: a "CM" packet from the hub, already verified by secOpenUdp()
void hubCmdHandle(const uint8_t* buf, int len) {
  if (!secOn() || !secSess.up) return;               // never in //legacy mode: nothing would be authenticated
  uint16_t id = ((uint16_t)buf[2] << 8) | buf[3];
  if (secPeerRole != RSL_ROLE_HUB) {
    hubCmdSendReply(id, "Refused: commands are taken only from a roip-hub.", HUBCMD_F_REFUSED);
    return;
  }
  if (hubCmdLastValid && id == hubCmdLastId) {       // a retry: same answer, not run again
    hubCmdSendReply(id, hubCmdLastReply, hubCmdLastFlags);
    return;
  }
  String text = "";
  for (int i = 4; i < len && (int)text.length() < HUBCMD_MAX_TEXT; i++) {
    char c = (char)buf[i];
    if (c >= 32 && c <= 126) text += c;
  }
  text.trim();
  while (text.startsWith("/")) text = text.substring(1);
  int comma = text.indexOf(',');
  String cmdLower = comma >= 0 ? text.substring(0, comma) : text;
  cmdLower.trim();
  cmdLower.toLowerCase();
  hubCmdCount++;
  String reply;
  uint8_t flags = 0;
  if (text.length() == 0 || !hubCmdAllowed(cmdLower)) {
    hubCmdRefused++;
    char msg[160];
    snprintf(msg, sizeof(msg), "[HUB] command //%s -- REFUSED, not allowed from the hub", text.c_str());
    consoleAsyncLine(msg);
    reply = "Refused: //" + cmdLower + " can't be run from the hub (ports, addresses, passwords and the link setup are changed on the board itself).";
    flags = HUBCMD_F_REFUSED;
  } else if (cmdLower == "reboot") {
    consoleAsyncLine("[HUB] command //reboot -- rebooting in 1 s");
    reply = "Rebooting in 1 s.";
    hubCmdRebootAtMs = millis() + 1000;
    if (hubCmdRebootAtMs == 0) hubCmdRebootAtMs = 1;
  } else {
    bool echo = (setupStep == SETUP_NONE);
    if (echo) { Con.print(F("\r\x1B[K[HUB] command: //")); Con.println(text); }
    CON_CAPTURE_MAX = 3800;                          // v103: room for //export (8 reply chunks)
    conEcho = echo;
    conCapture = "";
    conCaptureActive = true;
    hubCmdRunning = true;                            // v103
    handleConsoleLine(String("//") + text);          // lowercased inside, same as typing it
    hubCmdRunning = false;
    conCaptureActive = false;
    conEcho = true;
    CON_CAPTURE_MAX = 600;
    if (echo) { consolePrompt(); Con.print(consoleLineBuf); }
    reply = "";
    for (unsigned int i = 0; i < conCapture.length(); i++) {   // printable text and newlines only
      char c = conCapture.charAt(i);
      if (c == '\x1B') {                             // drop ANSI sequences like ESC[K
        while (i + 1 < conCapture.length() && !isalpha((unsigned char)conCapture.charAt(i + 1))) i++;
        i++;
        continue;
      }
      if (c == '\n' || (c >= 32 && c <= 126)) reply += c;
    }
    conCapture = "";
    reply.trim();
    if (dcnReplyIsError(dcnReplyText(reply))) flags = HUBCMD_F_ERROR;
  }
  hubCmdLastId = id;
  hubCmdLastValid = true;
  hubCmdLastReply = reply;
  hubCmdLastFlags = flags;
  hubCmdSendReply(id, reply, flags);
}

void dcnSendPing(int dir, int to) {
  dcnReply(dir, to, String("PING," DCN_BOARD_TYPE ",") + dcnUuid() + ",ONLINE");
}

void serviceDcnRollcall() {
  if (!dcnRollcallPending || (long)(millis() - dcnRollcallAtMs) < 0) return;
  dcnRollcallPending = false;
  dcnSendPing(dcnRollcallDir, dcnRollcallTo);
}

// Starts capturing console output for a DCN command (and echoing it to the
// USB console under a header line, unless //setup is asking a question).
void dcnCaptureBegin(int dir, const char* frame) {
  bool echo = (setupStep == SETUP_NONE);
  if (echo) {
    Con.print(F("\r\x1B[K[DCN] from "));
    Con.print(dir == DCN_DIR_BUS ? F("RS-485: ") : F("network: "));
    Con.println(frame);
  }
  conEcho = echo;
  conCapture = "";
  conCaptureActive = true;
}

String dcnCaptureEnd() {
  conCaptureActive = false;
  bool echoed = conEcho;
  conEcho = true;
  if (echoed) {
    consolePrompt();
    Con.print(consoleLineBuf);
  }
  String out = conCapture;
  conCapture = "";
  return out;
}

// frame = "/FFTT:PAYLOAD[:XX]" (no line ending), already known to be ours.
void dcnExecuteFrame(int dir, const char* frame) {
  int from = (frame[1] - '0') * 10 + (frame[2] - '0');
  String payload = String(frame + 6);
  int last = payload.lastIndexOf(':');
  if (last >= 0) {
    String tail = payload.substring(last + 1);
    tail.trim();
    if (tail.equalsIgnoreCase("XX")) payload = payload.substring(0, last);
  }
  payload.trim();
  if (payload.length() == 0) return;

  int comma = payload.indexOf(',');
  String cmd = (comma >= 0) ? payload.substring(0, comma) : payload;
  String args = (comma >= 0) ? payload.substring(comma + 1) : String("");
  cmd.trim();
  args.trim();
  String cmdUpper = cmd;
  cmdUpper.toUpperCase();
  String cmdLower = cmd;
  cmdLower.toLowerCase();
  dcnCmdCount++;

  // --- native DCN commands: quiet on the USB console unless //console,on ---
  if (cmdUpper == "PING" && args.length() == 0) {
    Log.printf("[DCN] /%02d%02u PING from %s -- answered\n", from, (unsigned)dcnSelfAddr, dir == DCN_DIR_BUS ? "RS-485" : "network");
    dcnSendPing(dir, from);
    return;
  }
  if (cmdUpper == "ROLLCALL") {
    dcnRollcallPending = true;
    dcnRollcallAtMs = millis() + (unsigned long)dcnSelfAddr * 200UL;
    dcnRollcallDir = dir;
    dcnRollcallTo = from;
    return;
  }
  if (cmdUpper == "STATUS" && args.length() == 0) {
    uint8_t we = weHearFlags();
    bool known = peerHearsKnown();
    uint8_t peer = peerHearsFlags;
    char p[100];
    snprintf(p, sizeof(p), "STATUS," DCN_BOARD_TYPE ",%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d",
             ethernetLinkOk() ? 1 : 0,
             isLinkAlive() ? 1 : 0,
             ((we & HEARS_AUDIO) && known && (peer & HEARS_AUDIO)) ? 1 : 0,
             (dcnClient.connected() && dcnAuthenticated && !dcnWaitingForAuth) ? 1 : 0,
             ((we & HEARS_GPIO) && known && (peer & HEARS_GPIO)) ? 1 : 0,
             pttInputActive ? 1 : 0, corOutputActive ? 1 : 0,
             gpioIn1Active ? 1 : 0, gpioIn2Active ? 1 : 0,
             gpioOut1Active ? 1 : 0, gpioOut2Active ? 1 : 0);
    dcnReply(dir, from, String(p));
    return;
  }
  if (cmdUpper == "NETPING") {
    String host = args;
    int count = PING_DEFAULT_COUNT;
    int c2 = args.indexOf(',');
    if (c2 >= 0) {
      host = args.substring(0, c2);
      count = args.substring(c2 + 1).toInt();
    }
    host.trim();
    host.toLowerCase();
    if (host.length() == 0) host = "8.8.8.8";
    if (count < 1 || count > 20) count = PING_DEFAULT_COUNT;
    dcnCaptureBegin(dir, frame);
    bool ok = netPingStart(host, count, true, dir, from);
    String out = dcnCaptureEnd();
    if (ok) dcnReply(dir, from, String("NETPING," DCN_BOARD_TYPE ",STARTED,") + pingTarget.toString());
    else dcnReply(dir, from, String("NETPING," DCN_BOARD_TYPE ",ERR,") + dcnReplyText(out));
    return;
  }

  // --- console commands from the allowed list ---
  if (!dcnCmdAllowed(cmdLower)) {
    dcnCmdRefused++;
    char msg[200];
    snprintf(msg, sizeof(msg), "[DCN] from %s: %s -- REFUSED, not allowed over DCN",
             dir == DCN_DIR_BUS ? "RS-485" : "network", frame);
    consoleAsyncLine(msg);
    dcnReply(dir, from, cmdUpper + "," DCN_BOARD_TYPE ",ERR,NOT ALLOWED");
    return;
  }
  dcnCaptureBegin(dir, frame);
  handleConsoleLine(String("//") + payload); // lowercased inside, same as typing it
  String out = dcnCaptureEnd();
  String text = dcnReplyText(out);
  bool err = dcnReplyIsError(text);
  String reply = cmdUpper + "," DCN_BOARD_TYPE + (err ? ",ERR" : ",OK");
  if (text.length() > 0) reply += "," + text;
  dcnReply(dir, from, reply);
}

// Runs one direction's bytes through the parser. Bytes to forward go to
// `out` (needs room for n + 6); a complete frame for this address is
// executed instead. Returns the number of bytes to forward.
int dcnFilter(int dir, const uint8_t* in, int n, uint8_t* out) {
  int o = 0;
  unsigned long now = millis();
  for (int i = 0; i < n; i++) {
    char c = (char)in[i];
    dcnpLastMs[dir] = now;
    bool swallow = dcnpSwallowLf[dir];
    dcnpSwallowLf[dir] = false;
    switch (dcnpState[dir]) {
      case DCNP_IDLE:
        if (c == '\n' && swallow) break; // LF of the CR+LF that ended our frame
        if (c == '/') {
          dcnpState[dir] = DCNP_HEAD;
          dcnpLen[dir] = 0;
          dcnpBuf[dir][dcnpLen[dir]++] = c;
        } else {
          out[o++] = c;
        }
        break;

      case DCNP_HEAD: {
        int k = dcnpLen[dir]; // position this byte would take: 1-4 digits, 5 ':'
        bool ok = (k <= 4) ? (c >= '0' && c <= '9') : (c == ':');
        if (!ok) {
          memcpy(out + o, dcnpBuf[dir], dcnpLen[dir]); // not a frame header -- release it
          o += dcnpLen[dir];
          dcnpLen[dir] = 0;
          if (c == '/') {
            dcnpBuf[dir][dcnpLen[dir]++] = c;   // could be the start of a real one
          } else {
            dcnpState[dir] = DCNP_IDLE;
            out[o++] = c;
          }
          break;
        }
        dcnpBuf[dir][dcnpLen[dir]++] = c;
        if (dcnpLen[dir] == 6) {
          int to = (dcnpBuf[dir][3] - '0') * 10 + (dcnpBuf[dir][4] - '0');
          if (to == dcnSelfAddr) {
            dcnpState[dir] = DCNP_MINE;
          } else {
            memcpy(out + o, dcnpBuf[dir], 6);
            o += 6;
            dcnpLen[dir] = 0;
            dcnpState[dir] = DCNP_PASS;
          }
        }
        break;
      }

      case DCNP_MINE:
        if (c == '\r' || c == '\n') {
          dcnpBuf[dir][dcnpLen[dir]] = 0;
          dcnpState[dir] = DCNP_IDLE;
          dcnpSwallowLf[dir] = (c == '\r');
          dcnpLen[dir] = 0;
          dcnExecuteFrame(dir, dcnpBuf[dir]);
        } else if (dcnpLen[dir] < DCN_FRAME_MAX) {
          dcnpBuf[dir][dcnpLen[dir]++] = c;
        } else {
          dcnpState[dir] = DCNP_DISCARD;
          dcnEvent("frame for address %02u longer than %d characters -- dropped", (unsigned)dcnSelfAddr, DCN_FRAME_MAX);
        }
        break;

      case DCNP_PASS:
        out[o++] = c;
        if (c == '\r' || c == '\n') dcnpState[dir] = DCNP_IDLE;
        break;

      case DCNP_DISCARD:
        if (c == '\r' || c == '\n') {
          dcnpState[dir] = DCNP_IDLE;
          dcnpLen[dir] = 0;
          dcnpSwallowLf[dir] = (c == '\r');
        }
        break;
    }
  }
  return o;
}

// Called every pass: releases a held "/FFTT" that never completed, and ends
// a frame of ours that stopped without a line ending (run if it ends in
// ":XX", dropped otherwise). Returns bytes to forward (in `out`).
int dcnParserTimeout(int dir, uint8_t* out) {
  uint8_t st = dcnpState[dir];
  if (st == DCNP_IDLE) return 0;
  unsigned long gap = millis() - dcnpLastMs[dir];
  if (st == DCNP_HEAD) {
    if (gap < DCN_HEAD_HOLD_MS) return 0;
    int n = dcnpLen[dir];
    memcpy(out, dcnpBuf[dir], n);
    dcnParserReset(dir);
    return n;
  }
  if (gap < DCN_FRAME_GAP_MS) return 0;
  if (st == DCNP_MINE) {
    dcnpBuf[dir][dcnpLen[dir]] = 0;
    int L = dcnpLen[dir];
    bool endsXX = L >= 9 && dcnpBuf[dir][L - 3] == ':' &&
                  (dcnpBuf[dir][L - 2] == 'X' || dcnpBuf[dir][L - 2] == 'x') &&
                  (dcnpBuf[dir][L - 1] == 'X' || dcnpBuf[dir][L - 1] == 'x');
    dcnpState[dir] = DCNP_IDLE;
    dcnpLen[dir] = 0;
    if (endsXX) dcnExecuteFrame(dir, dcnpBuf[dir]);
    else dcnEvent("incomplete frame for address %02u (no :XX or line end) -- dropped", (unsigned)dcnSelfAddr);
    return 0;
  }
  dcnParserReset(dir); // PASS / DISCARD: nothing held
  return 0;
}

// v91: a verified serial payload from the network, in slices the DCN filter handles.
void dcnDeliverFromNet(const uint8_t* data, int len) {
  static uint8_t out[128 + 8];
  bool parsing = (dcnSelfAddr != 0);
  while (len > 0) {
    int part = len > 128 ? 128 : len;
    int n = part;
    const uint8_t* fwd = data;
    if (parsing) {
      n = dcnFilter(DCN_DIR_NET, data, part, out);
      fwd = out;
    }
    if (n > 0) dcnBusWrite(fwd, n);
    data += part;
    len -= part;
  }
}

void serviceDcnBus() {
  serviceDcnConnection();

  bool linkOk = dcnClient.connected() && dcnAuthenticated;
  bool parsing = (dcnSelfAddr != 0);
  static uint8_t out[128 + 8];

  if (parsing) {
    int n = dcnParserTimeout(DCN_DIR_BUS, out);
    if (n > 0 && linkOk) dcnNetWrite(out, n);
    n = dcnParserTimeout(DCN_DIR_NET, out);
    if (n > 0) dcnBusWrite(out, n);
    serviceDcnRollcall();
  }

  if (!linkOk && !parsing) {
    // Either no link, or a link that hasn't (yet, or ever) passed auth —
    // don't bridge any bytes in that state.
    // v72: say so when RS-485 data is arriving with nowhere to go -- that
    // separates "serial side is fine, network isn't" from "nothing is
    // coming in on RS-485". Bytes are left in the UART buffer as before.
    int waiting = ch1HasUart() ? DcnSerial.available() : 0;
    if (waiting > 0 && (millis() - dcnLastUnbridgedLogMs) >= DCN_UNBRIDGED_LOG_INTERVAL_MS) {
      dcnLastUnbridgedLogMs = millis();
      dcnEvent("RS-485 data arriving (%d bytes waiting) but no %s DCN link -- not forwarded",
               waiting, dcnClient.connected() ? "authenticated" : "connected");
    }
    return;
  }

  // --- Local RS-485 -> network ---
  // (v80: with an address set, the bus is read even with no network link, so
  // frames for this board still get answered; anything else read then is
  // dropped rather than left in the UART buffer.)
  if (ch1HasUart() && DcnSerial.available()) {
    uint8_t buf[128];
    int len = 0;
    while (DcnSerial.available() && len < (int)sizeof(buf)) {
      buf[len++] = DcnSerial.read();
    }
    int n = len;
    const uint8_t* fwd = buf;
    if (parsing) {
      n = dcnFilter(DCN_DIR_BUS, buf, len, out);
      fwd = out;
    }
    if (n > 0) {
      if (linkOk) {
        dcnNetWrite(fwd, n);
      } else if ((millis() - dcnLastDroppedLogMs) >= DCN_UNBRIDGED_LOG_INTERVAL_MS) {
        dcnLastDroppedLogMs = millis();
        dcnEvent("RS-485 data arriving but no %s DCN link -- %d bytes not forwarded (frames for address %02u still answered)",
                 dcnClient.connected() ? "authenticated" : "connected", n, (unsigned)dcnSelfAddr);
      }
    }
  }

  if (!linkOk) return;

  // --- Network -> local RS-485 ---
  if (secOn()) {   // v91: sealed records
    if (dcnClient.available() && !secTcpRead(dcnClient, secSess, dcnRx, RSL_CH_DCN, dcnDeliverFromNet)) {
      dcnEvent("a serial record from %s failed its check -- closing the connection", dcnClient.remoteIP().toString().c_str());
      dcnCloseQuick(dcnClient);
    }
    return;
  }
  if (dcnClient.available()) {
    uint8_t buf[128];
    int len = 0;
    while (dcnClient.available() && len < (int)sizeof(buf)) {
      buf[len++] = dcnClient.read();
    }
    int n = len;
    const uint8_t* fwd = buf;
    if (parsing) {
      n = dcnFilter(DCN_DIR_NET, buf, len, out);
      fwd = out;
    }
    if (n > 0) dcnBusWrite(fwd, n);
  }
}

// ============================================================================
// STATUS LEDS
// ============================================================================

void serviceStatusLed() {
  unsigned long now = millis();
  bool ethLinkUp = (Ethernet.linkStatus() == LinkON);
  bool peerConnected = isLinkAlive();
  bool anyAudioActive = pttInputActive || corOutputActive;
  bool dcnDataActive = (now - dcnLastActivityMs) < DCN_ACTIVITY_DISPLAY_MS;
  bool anyNetworkActivity = anyAudioActive || dcnDataActive;

  // v87: serial channel 2 data counts as traffic too
  if (ser2Up && (now - ser2LastActivityMs) < DCN_ACTIVITY_DISPLAY_MS) anyNetworkActivity = true;

  // Status LED (Network LED on the next-generation board) -- physical Ethernet link.
  // v88: all LEDs through ledSet(), which knows which board this is.
  if (ethLinkUp) {
    ledSet(LED_NETWORK, true);
    statusLedState = true; // keep state consistent so a mode change doesn't glitch the next toggle
  } else {
    if (now - lastStatusBlinkMs > STATUS_LED_BLINK_MS) {
      lastStatusBlinkMs = now;
      statusLedState = !statusLedState;
      ledSet(LED_NETWORK, statusLedState);
    }
  }

  // Link LED -- peer board reachability.
  ledSet(LED_LINK, peerConnected);

  // v88: GPIO LEDs (next-generation board): the inputs as read, the outputs as driven.
  ledSet(LED_GPIO_IN1, gpioIn1DebouncedState);
  ledSet(LED_GPIO_OUT1, gpioOut1Active);
  ledSet(LED_GPIO_IN2, gpioIn2DebouncedState);
  ledSet(LED_GPIO_OUT2, gpioOut2Active);

  // Connect LED -- network activity (audio either direction, or DCN
  // serial data either direction). Gated on peerConnected (mirrors the
  // Link LED) -- with no end-to-end link to the other board, there's no
  // real data flow to indicate, so this stays off outright rather than
  // blinking on purely local activity (e.g. PTT pressed with no peer to
  // send it to).
  if (peerConnected && anyNetworkActivity) {
    if (now - lastConnectBlinkMs > CONNECT_LED_BLINK_MS) {
      lastConnectBlinkMs = now;
      connectLedState = !connectLedState;
      ledSet(LED_TRAFFIC, connectLedState);
    }
  } else {
    ledSet(LED_TRAFFIC, false);
    connectLedState = false;
  }
}

// ============================================================================
// DATA RATE REPORTING (v76) -- //bitrate, //bitrate,on|off|reset
// ============================================================================

void brReset() {
  memset(brPkts, 0, sizeof(brPkts));
  memset(brPayload, 0, sizeof(brPayload));
  memset(brIp, 0, sizeof(brIp));
  memset(brEth, 0, sizeof(brEth));
  memset(brSnapPkts, 0, sizeof(brSnapPkts));
  memset(brSnapPayload, 0, sizeof(brSnapPayload));
  memset(brSnapIp, 0, sizeof(brSnapIp));
  memset(brSnapEth, 0, sizeof(brSnapEth));
  brWinMs = 0;
  brWinStartMs = millis();
  brResetMs = brWinStartMs;
  brEverReset = true;
  brVolBytes = 0;
  brWinSeq++;   // v81: redraw the DATA RATE page now
}

// kbps from a byte count over ms milliseconds (bytes*8/ms == kbit/s)
float brKbps(uint64_t bytes, unsigned long ms) {
  return ms == 0 ? 0.0f : (float)((double)bytes * 8.0 / (double)ms);
}

// Expected on-the-wire rate of a continuous audio stream with this
// board's current codec, at 100 packets/s (10 ms frames). Opus is an
// estimate: its packet size follows the bitrate setting, frame by frame.
void brExpectedAudio(uint32_t &payload, uint32_t &eth) {
  uint32_t body;
  switch (audioCodecMode) {
    case AUDIO_PKT_ADPCM: body = ADPCM_PAYLOAD_BYTES; break;
    case AUDIO_PKT_ULAW:  body = SAMPLES_PER_PACKET; break;
    case AUDIO_PKT_OPUS:  body = opusBitrate / 8 / (opus20Active() ? 50 : 100); break;
    default:              body = SAMPLES_PER_PACKET * sizeof(int16_t); break;
  }
  payload = 5 + body; // type byte + 4-byte sequence number
  eth = payload + BR_UDP_HDR + BR_ETH_HDR;
  if (eth < BR_ETH_MIN) eth = BR_ETH_MIN;
  if (audioCodecMode == AUDIO_PKT_OPUS && opus20Active()) {
    // v85: per-packet figures for 50 packets/s, expressed per 10 ms like the
    // other codecs so the caller's x100 arithmetic still gives per-second rates.
    payload = (payload + 1) / 2;
    eth = (eth + 1) / 2;
  }
}

void serviceBitrateStats() {
  unsigned long now = millis();
  if (brResetMs == 0) { brResetMs = now; brWinStartMs = now; }
  if (now - brWinStartMs < 1000) return;
  brWinMs = now - brWinStartMs;
  brWinStartMs = now;
  for (int d = 0; d < 2; d++) {
    for (int c = 0; c < BR_COUNT; c++) {
      brWinPkts[d][c] = (uint32_t)(brPkts[d][c] - brSnapPkts[d][c]);
      brWinPayload[d][c] = (uint32_t)(brPayload[d][c] - brSnapPayload[d][c]);
      brWinIp[d][c] = (uint32_t)(brIp[d][c] - brSnapIp[d][c]);
      brWinEth[d][c] = (uint32_t)(brEth[d][c] - brSnapEth[d][c]);
      brSnapPkts[d][c] = brPkts[d][c];
      brSnapPayload[d][c] = brPayload[d][c];
      brSnapIp[d][c] = brIp[d][c];
      brSnapEth[d][c] = brEth[d][c];
      brVolBytes += brWinIp[d][c]; // v81: total volume, IP level, both directions
    }
  }
  brWinSeq++; // v81: new figures for the DATA RATE page
  lvlRoll();  // v83: level meter, same 1-second window
  if (brLiveEnabled && setupStep == SETUP_NONE) {
    uint32_t outIp = 0, inIp = 0;
    for (int c = 0; c < BR_COUNT; c++) { outIp += brWinIp[0][c]; inIp += brWinIp[1][c]; }
    char line[180];
    snprintf(line, sizeof(line),
             "[RATE] audio out %.1f kbps (%lu pkt/s) in %.1f kbps (%lu pkt/s) | DCN out %.1f in %.1f | total out %.1f in %.1f kbps (IP)",
             brKbps(brWinIp[0][BR_AUDIO], brWinMs), (unsigned long)(brWinPkts[0][BR_AUDIO] * 1000UL / brWinMs),
             brKbps(brWinIp[1][BR_AUDIO], brWinMs), (unsigned long)(brWinPkts[1][BR_AUDIO] * 1000UL / brWinMs),
             brKbps(brWinIp[0][BR_DCN], brWinMs), brKbps(brWinIp[1][BR_DCN], brWinMs),
             brKbps(outIp, brWinMs), brKbps(inIp, brWinMs));
    Con.println(line);
  }
}

void brPrintRow(const char* name, const char* dir, uint64_t pkts, uint64_t pay, uint64_t ip, uint64_t eth, unsigned long ms) {
  char row[110];
  float pps = ms ? (float)((double)pkts * 1000.0 / (double)ms) : 0.0f;
  uint64_t wire = eth + pkts * BR_WIRE_EXTRA;
  snprintf(row, sizeof(row), "  %-10s %-4s %7.1f %9.1f %9.1f %9.1f %9.1f",
           name, dir, pps, brKbps(pay, ms), brKbps(ip, ms), brKbps(eth, ms), brKbps(wire, ms));
  Con.println(row);
}

void brPrintTable(bool window) {
  static const char* names[BR_COUNT] = { "Audio", "Heartbeat", "GPIO", "DCN (est)" };
  unsigned long ms = window ? brWinMs : (millis() - brResetMs);
  Con.println(F("  Channel    Dir    pkt/s   payload        IP  Ethernet      wire   (kbps)"));
  uint64_t tp[2] = {0, 0}, tpay[2] = {0, 0}, tip[2] = {0, 0}, teth[2] = {0, 0};
  for (int c = 0; c < BR_COUNT; c++) {
    for (int d = 0; d < 2; d++) {
      uint64_t p = window ? brWinPkts[d][c] : brPkts[d][c];
      uint64_t pay = window ? brWinPayload[d][c] : brPayload[d][c];
      uint64_t ip = window ? brWinIp[d][c] : brIp[d][c];
      uint64_t eth = window ? brWinEth[d][c] : brEth[d][c];
      brPrintRow(names[c], d == 0 ? "out" : "in", p, pay, ip, eth, ms);
      tp[d] += p; tpay[d] += pay; tip[d] += ip; teth[d] += eth;
    }
  }
  brPrintRow("Total", "out", tp[0], tpay[0], tip[0], teth[0], ms);
  brPrintRow("Total", "in", tp[1], tpay[1], tip[1], teth[1], ms);
}

void printBitrateStatus() {
  Con.println(F("--- Data rates ---"));
  if (brWinMs == 0) {
    Con.println(F("  (first 1-second window not finished yet -- try again in a moment)"));
  } else {
    Con.print(F("Last "));
    Con.print(brWinMs);
    Con.println(F(" ms:"));
    brPrintTable(true);
  }
  Con.print(F("Average over "));
  Con.print((millis() - brResetMs) / 1000);
  Con.println(brEverReset ? F(" s since //bitrate,reset:") : F(" s since boot:"));
  brPrintTable(false);
  {
    char vol[12];
    fmtVolume(vol, sizeof(vol), brVolBytes);
    Con.print(F("Data volume, in + out at IP level: "));
    Con.print(vol);
    Con.println(brEverReset ? F(" since //bitrate,reset") : F(" since boot"));
  }

  uint32_t pay, eth;
  brExpectedAudio(pay, eth);
  const char* codecName = audioCodecMode == AUDIO_PKT_ADPCM ? "ADPCM" :
                          audioCodecMode == AUDIO_PKT_ULAW ? "u-law" :
                          audioCodecMode == AUDIO_PKT_OPUS ? "Opus" : "PCM";
  char line[140];
  snprintf(line, sizeof(line),
           "Expected while sending audio (%s, %d pkt/s): payload %.1f, IP %.1f, Ethernet %.1f, wire %.1f kbps",
           codecName, (audioCodecMode == AUDIO_PKT_OPUS && opus20Active()) ? 50 : 100,
           pay * 0.8f, (audioCodecMode == AUDIO_PKT_OPUS && opus20Active()) ? (pay + BR_UDP_HDR / 2) * 0.8f : (pay + BR_UDP_HDR) * 0.8f,
           eth * 0.8f, (audioCodecMode == AUDIO_PKT_OPUS && opus20Active()) ? (eth + BR_WIRE_EXTRA / 2) * 0.8f : (eth + BR_WIRE_EXTRA) * 0.8f);
  Con.println(line);
  if (audioCodecMode == AUDIO_PKT_OPUS) {
    Con.println(F("  (Opus packet size varies frame to frame; the expected figure assumes exactly //opusbitrate.)"));
  }
  Con.println(F("payload = UDP/TCP data; IP = +28 B UDP/IP (+40 TCP); Ethernet = +18 B, 64 B minimum;"));
  Con.println(F("wire = +20 B preamble and gap. DCN is an estimate: TCP ACKs are handled inside the W5500."));
}

// ============================================================================
// WI-FI SETUP MODE (v72) -- hold the mode button while powering up.
//
// The board starts its own Wi-Fi network, "SRS-ROIP-xxxx" (last 4 hex
// digits of its MAC). The network password is shown on the display and the
// USB console, so it's only available to someone at the board. Join it from
// a phone or laptop and the setup page opens by itself (captive portal), or
// browse to http://192.168.4.1. The page asks the same questions as
// //setup. Saving stores the settings and reboots into normal operation.
//
// Nothing else runs in this mode -- no Ethernet, audio or DCN -- and Wi-Fi
// is never turned on in normal operation. The board reboots to normal after
// CONFIG_IDLE_TIMEOUT_MS with no page activity (so a stuck button can't
// leave a site down), or when the mode button is pressed again.
//
// Why Wi-Fi and not Bluetooth: the ESP32-S3 has Bluetooth Low Energy only,
// not Classic Bluetooth serial, so a Bluetooth version would need a BLE
// terminal app on the phone. A Wi-Fi setup page works in any phone browser
// with nothing to install -- the same approach as the ARGUS devices.
// ============================================================================
const unsigned long CONFIG_HOLD_MS = 2000;
const unsigned long CONFIG_IDLE_TIMEOUT_MS = 600000; // 10 min
WebServer cfgWeb(80);
DNSServer cfgDns;
String cfgApSsid = "";
String cfgApPass = "";
unsigned long cfgLastActivityMs = 0;
bool cfgRebootPending = false;
unsigned long cfgRebootAtMs = 0;

void cfgDisplay(const char* l1, const char* l2, const char* l3, const char* l4) {
#ifdef DISPLAY_SSD1309
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_6x10_tf);
  const char* lines[4] = { l1, l2, l3, l4 };
  for (int i = 0; i < 4; i++) if (lines[i]) u8g2.drawStr(0, 12 + i * 16, lines[i]);
  u8g2.sendBuffer();
#endif
#ifdef DISPLAY_LCD16X2
  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print(l1 ? l1 : "");
  lcd.setCursor(0, 1);
  lcd.print(l2 ? l2 : "");
#endif
}

// v83: the OLED shows a QR code a phone camera can scan to join the setup
// network, with the network name and password beside it. Drawn as dark
// modules on a light square, which every phone scanner reads. Uses ESP-IDF's
// QR generator (part of the core); falls back to text if it can't encode.
#ifdef DISPLAY_SSD1309
bool cfgQrDrawn = false;
void cfgQrDisplayFn(esp_qrcode_handle_t qr) {
  int n = esp_qrcode_get_size(qr);
  int scale = (n * 2 + 4 <= 64) ? 2 : 1;
  int box = n * scale + 4;                  // 2-pixel quiet zone each side
  u8g2.setDrawColor(1);
  u8g2.drawBox(0, 0, box, box);
  u8g2.setDrawColor(0);
  for (int y = 0; y < n; y++)
    for (int x = 0; x < n; x++)
      if (esp_qrcode_get_module(qr, x, y)) u8g2.drawBox(2 + x * scale, 2 + y * scale, scale, scale);
  u8g2.setDrawColor(1);
  cfgQrDrawn = true;
}
#endif

// Two alternating screens on the 2-line LCD; the OLED shows the QR code.
void cfgShowScreen(int phase) {
  String pw = "PW: " + cfgApPass;
#ifdef DISPLAY_LCD16X2
  if (phase == 0) cfgDisplay(cfgApSsid.c_str(), pw.c_str(), nullptr, nullptr);
  else cfgDisplay("WI-FI SETUP MODE", "192.168.4.1", nullptr, nullptr);
#else
  (void)phase;
#ifdef DISPLAY_SSD1309
  static bool drawnOnce = false;
  if (drawnOnce) return;                    // static screen: draw it once
  String wifi = "WIFI:T:WPA;S:" + cfgApSsid + ";P:" + cfgApPass + ";;";
  u8g2.clearBuffer();
  cfgQrDrawn = false;
  esp_qrcode_config_t qc = {};
  qc.display_func = cfgQrDisplayFn;
  qc.max_qrcode_version = 3;                // 29x29 modules = 58 px at 2x
  qc.qrcode_ecc_level = ESP_QRCODE_ECC_LOW;
  esp_qrcode_generate(&qc, wifi.c_str());
  if (cfgQrDrawn) {
    u8g2.setFont(u8g2_font_helvB08_tf);
    u8g2.drawStr(66, 9, "WI-FI SETUP");
    u8g2.setFont(u8g2_font_5x8_tf);
    u8g2.drawStr(66, 21, "Scan to join:");
    u8g2.drawStr(66, 32, cfgApSsid.c_str());
    String p2 = "PW " + cfgApPass;
    u8g2.drawStr(66, 43, p2.c_str());
    u8g2.drawStr(66, 54, "then open");
    u8g2.drawStr(66, 63, "192.168.4.1");
    u8g2.sendBuffer();
    drawnOnce = true;
    return;
  }
#endif
  cfgDisplay("WI-FI SETUP MODE", cfgApSsid.c_str(), pw.c_str(), "http://192.168.4.1");
#endif
}

// True when the mode button is held at power-up and stays held for
// CONFIG_HOLD_MS. Released early = normal start.
bool configModeRequested() {
  if (digitalRead(PIN_MODE_BTN) != LOW) return false;
  Con.println(F("Mode button held at power-up -- keep holding for Wi-Fi setup mode..."));
  cfgDisplay("Keep holding for", "Wi-Fi setup mode", nullptr, nullptr);
  unsigned long t0 = millis();
  while (millis() - t0 < CONFIG_HOLD_MS) {
    if (digitalRead(PIN_MODE_BTN) != LOW) {
      Con.println(F("Released -- normal start."));
      cfgDisplay("Normal start", nullptr, nullptr, nullptr);
      delay(400);
      return false;
    }
    delay(10);
  }
  return true;
}

// Per-board Wi-Fi password: 8 hex digits from a salted hash of the chip ID.
// Shown on the display, so it's only useful to someone standing at the board.
String cfgMakeApPassword() {
  uint64_t id = ESP.getEfuseMac();
  uint32_t h = 2166136261UL; // FNV-1a
  const char* salt = "SRS-ROIP-setup";
  for (const char* c = salt; *c; c++) { h ^= (uint8_t)*c; h *= 16777619UL; }
  for (int i = 0; i < 8; i++) { h ^= (uint8_t)(id >> (i * 8)); h *= 16777619UL; }
  char buf[9];
  snprintf(buf, sizeof(buf), "%08lx", (unsigned long)h);
  return String(buf);
}

String htmlEsc(const String &in) {
  String out;
  out.reserve(in.length() + 8);
  for (unsigned int i = 0; i < in.length(); i++) {
    char c = in.charAt(i);
    if (c == '&') out += F("&amp;");
    else if (c == '<') out += F("&lt;");
    else if (c == '>') out += F("&gt;");
    else if (c == '"') out += F("&quot;");
    else if (c == '\'') out += F("&#39;");
    else out += c;
  }
  return out;
}

void cfgSendPage(const String &body) {
  String h;
  h.reserve(body.length() + 2200);
  h += F("<!doctype html><html><head><meta charset='utf-8'>"
         "<meta name='viewport' content='width=device-width,initial-scale=1'>"
         "<title>ROIP setup</title><style>"
         ":root{--bg:#f4f5f7;--card:#fff;--text:#1d2330;--muted:#5b6475;--line:#d5d9e0;--accent:#1f5fbf}"
         "@media (prefers-color-scheme:dark){:root{--bg:#15181e;--card:#1f232b;--text:#e6e8ec;--muted:#9aa3b2;--line:#353b46;--accent:#4c8ef0}}"
         "body{font-family:system-ui,-apple-system,sans-serif;margin:0;padding:16px;background:var(--bg);color:var(--text)}"
         "main{max-width:460px;margin:0 auto}h1{font-size:20px;margin:4px 0}"
         ".sub{color:var(--muted);font-size:13px;margin-bottom:16px}"
         "fieldset{border:1px solid var(--line);border-radius:8px;background:var(--card);margin:0 0 14px;padding:10px 14px 14px}"
         "legend{font-weight:600;padding:0 4px}"
         "label{display:block;font-size:13px;color:var(--muted);margin:10px 0 4px}"
         "input[type=text],select{width:100%;box-sizing:border-box;padding:10px;font-size:16px;border:1px solid var(--line);"
         "border-radius:6px;background:var(--card);color:var(--text)}"
         "input:disabled{opacity:.45}"
         ".radio{display:flex;gap:20px;margin-top:6px}.radio label{display:flex;align-items:center;gap:6px;margin:0;font-size:15px;color:var(--text)}"
         ".hint{font-size:12px;color:var(--muted);margin-top:4px}"
         ".msg{padding:10px 12px;border-radius:6px;margin-bottom:14px;font-size:14px;line-height:1.4}"
         ".err{background:#fde8e8;color:#8a1c1c}.ok{background:#e6f4ea;color:#1e5b31}"
         "button{width:100%;padding:12px;font-size:16px;border:0;border-radius:6px;background:var(--accent);color:#fff;margin-top:4px}"
         "button.sec{background:transparent;color:var(--muted);border:1px solid var(--line);margin-top:10px}"
         "</style></head><body><main>");
  h += body;
  h += F("</main></body></html>");
  cfgWeb.send(200, "text/html", h);
}

// v83: one <option>, marked selected when it's the current value.
void cfgOption(String &b, const char* value, const char* label, bool sel) {
  b += F("<option value='");
  b += value;
  b += F("'");
  if (sel) b += F(" selected");
  b += F(">");
  b += label;
  b += F("</option>");
}

void cfgSendForm(bool dhcp, const String &sip, const String &smask, const String &sgw,
                 const String &remote, const String &pw, const String &errMsg,
                 uint8_t ain, uint8_t aout, uint8_t codec, uint32_t obr) {
  String b;
  b.reserve(2600);
  b += F("<h1>ROIP setup</h1><div class='sub'>Sierra Radio Systems &middot; firmware v" FW_VERSION_NUM " &middot; MAC ");
  char mac[18];
  snprintf(mac, sizeof(mac), "%02X:%02X:%02X:%02X:%02X:%02X",
           macAddress[0], macAddress[1], macAddress[2], macAddress[3], macAddress[4], macAddress[5]);
  b += mac;
  b += F("</div>");
  if (errMsg.length() > 0) {
    b += F("<div class='msg err'>");
    b += errMsg;
    b += F("</div>");
  }
  b += F("<form method='post' action='/save'>"
         "<fieldset><legend>This board's network</legend><div class='radio'>"
         "<label><input type='radio' name='mode' id='s' value='static'");
  if (!dhcp) b += F(" checked");
  b += F(">Static IP</label><label><input type='radio' name='mode' id='d' value='dhcp'");
  if (dhcp) b += F(" checked");
  b += F(">DHCP</label></div>"
         "<label for='ip'>Static IP address</label><input type='text' id='ip' name='ip' inputmode='decimal' value='");
  b += htmlEsc(sip);
  b += F("'><label for='mk'>Netmask</label><input type='text' id='mk' name='mk' inputmode='decimal' value='");
  b += htmlEsc(smask);
  b += F("'><label for='gw'>Gateway</label><input type='text' id='gw' name='gw' inputmode='decimal' value='");
  b += htmlEsc(sgw);
  b += F("'></fieldset>"
         "<fieldset><legend>Remote site</legend>"
         "<label for='rm'>Other board's public (WAN) address</label>"
         "<input type='text' id='rm' name='rm' autocapitalize='off' autocorrect='off' spellcheck='false' value='");
  b += htmlEsc(remote);
  b += F("'><div class='hint'>An IP address or DNS name, e.g. parc1.mywire.org</div></fieldset>"
         "<fieldset><legend>Link password</legend>"
         "<label for='pw'>Must match the other board exactly (case-sensitive)</label>"
         "<input type='text' id='pw' name='pw' autocapitalize='off' autocorrect='off' spellcheck='false' autocomplete='off' value='");
  b += htmlEsc(pw);
  b += F("'></fieldset>");
  // v83: audio
  b += F("<fieldset><legend>Audio</legend><label for='ai'>Audio input</label><select id='ai' name='ai'>");
  cfgOption(b, "flat", "Flat", ain == EMPH_FLAT);
  cfgOption(b, "de", "De-emphasis (from a radio's discriminator)", ain == EMPH_DE);
  cfgOption(b, "pre", "Pre-emphasis", ain == EMPH_PRE);
  b += F("</select><label for='ao'>Audio output</label><select id='ao' name='ao'>");
  cfgOption(b, "flat", "Flat", aout == EMPH_FLAT);
  cfgOption(b, "pre", "Pre-emphasis (to a radio's modulator)", aout == EMPH_PRE);
  cfgOption(b, "de", "De-emphasis", aout == EMPH_DE);
  b += F("</select><label for='cd'>Codec for the audio this board sends</label><select id='cd' name='cd'>");
  cfgOption(b, "pcm", "PCM -- 282 kbps, best quality", codec == AUDIO_PKT_PCM);
  cfgOption(b, "ulaw", "u-law -- 154 kbps", codec == AUDIO_PKT_ULAW);
  cfgOption(b, "adpcm", "ADPCM -- 93 kbps", codec == AUDIO_PKT_ADPCM);
  cfgOption(b, "opus", "Opus -- 33-90 kbps, set below", codec == AUDIO_PKT_OPUS);
  b += F("</select><label for='ob'>Opus bitrate (6000-64000 bps)</label>"
         "<input type='text' id='ob' name='ob' inputmode='numeric' value='");
  b += String(obr);
  b += F("'><div class='hint'>Rates are per direction on the internet. 16000 gives very good voice at about 42 kbps.</div></fieldset>"
         "<button type='submit'>Save and restart</button></form>"
         "<form method='post' action='/exit'><button class='sec' type='submit'>Exit without saving</button></form>"
         "<div class='hint' style='margin-top:14px'>The board returns to normal operation by itself after 10 minutes with no activity here.</div>"
         "<script>function t(){var d=document.getElementById('d').checked;"
         "['ip','mk','gw'].forEach(function(i){document.getElementById(i).disabled=d;});}"
         "document.getElementById('d').onchange=t;document.getElementById('s').onchange=t;t();"
         "function o(){document.getElementById('ob').disabled=document.getElementById('cd').value!='opus';}"
         "document.getElementById('cd').onchange=o;o();</script>");
  cfgSendPage(b);
}

void cfgHandleRoot() {
  cfgLastActivityMs = millis();
  cfgSendForm(useDhcp, staticIP.toString(), staticNetmask.toString(), staticGateway.toString(),
              foSiteText[0], foPass[0],   /* v90: site #1 */ "", audioInEmph, audioOutEmph, audioCodecMode, opusBitrate);
}

void cfgHandleSave() {
  cfgLastActivityMs = millis();
  bool dhcp = (cfgWeb.arg("mode") == "dhcp");
  String sip = cfgWeb.arg("ip");   sip.trim();
  String smask = cfgWeb.arg("mk"); smask.trim();
  String sgw = cfgWeb.arg("gw");   sgw.trim();
  String remote = cfgWeb.arg("rm"); remote.trim();
  String pw = cfgWeb.arg("pw");    pw.trim();
  // v83: audio
  String ais = cfgWeb.arg("ai"), aos = cfgWeb.arg("ao"), cds = cfgWeb.arg("cd"), obs = cfgWeb.arg("ob");
  uint8_t ain = (ais == "de") ? EMPH_DE : (ais == "pre") ? EMPH_PRE : EMPH_FLAT;
  uint8_t aout = (aos == "de") ? EMPH_DE : (aos == "pre") ? EMPH_PRE : EMPH_FLAT;
  uint8_t codec = (cds == "ulaw") ? AUDIO_PKT_ULAW : (cds == "adpcm") ? AUDIO_PKT_ADPCM : (cds == "opus") ? AUDIO_PKT_OPUS : AUDIO_PKT_PCM;
  obs.trim();
  long obrL = obs.length() ? obs.toInt() : (long)opusBitrate;
  // Disabled fields aren't submitted -- keep the stored static values on screen.
  if (dhcp) {
    if (sip.length() == 0) sip = staticIP.toString();
    if (smask.length() == 0) smask = staticNetmask.toString();
    if (sgw.length() == 0) sgw = staticGateway.toString();
  }

  String err = "";
  IPAddress ip, mk, gw;
  if (!dhcp) {
    if (!ip.fromString(sip) || ip == IPAddress(0, 0, 0, 0) || ip == IPAddress(255, 255, 255, 255))
      err += F("The static IP address isn't valid.<br>");
    if (!mk.fromString(smask) || !netmaskIsValid(mk))
      err += F("The netmask isn't valid (for example 255.255.255.0).<br>");
    if (!gw.fromString(sgw) || gw == IPAddress(0, 0, 0, 0))
      err += F("The gateway address isn't valid.<br>");
    else if (err.length() == 0 && ((uint32_t)ip & (uint32_t)mk) != ((uint32_t)gw & (uint32_t)mk))
      err += F("The gateway must be on the same network as the static IP address (check the netmask).<br>");
  }
  String remoteLower = remote;
  remoteLower.toLowerCase();
  IPAddress rip;
  bool remoteIsIp = rip.fromString(remoteLower) && rip != IPAddress(0, 0, 0, 0);
  String host = "";
  if (!remoteIsIp) {
    host = extractHostname(remoteLower); // also strips http://, :port, /path
    if (host.length() == 0) err += F("The remote site must be an IP address or DNS name.<br>");
  }
  if (codec == AUDIO_PKT_OPUS && (obrL < 6000 || obrL > 64000)) err += F("The Opus bitrate must be 6000-64000.<br>");
  if (pw.length() == 0) err += F("The link password can't be empty.<br>");
  else if (pw.length() > 60) err += F("The link password is too long (60 characters max).<br>");
  else if (!secLegacy && ((int)pw.length() < RSL_MIN_PASS_LEN || pw == DCN_DEFAULT_PASSWORD))   // v91
    err += F("The link key needs at least 12 characters (not the factory default). Use the same key as the other box, or the key the hub's Add box page gave you.<br>");

  if (err.length() > 0) {
    cfgSendForm(dhcp, sip, smask, sgw, remote, pw, err, ain, aout, codec, (uint32_t)(obrL > 0 ? obrL : 64000));
    return;
  }
  applyAudioChoices(ain, aout, codec, (uint32_t)obrL); // v83

  saveUseDhcp(dhcp);
  if (!dhcp) {
    saveStaticIp(ip);
    saveStaticNetmask(mk);
    saveStaticGateway(gw);
  }
  if (remoteIsIp) saveDcnRemoteIp(rip);
  else saveDcnRemoteHost(host);
  saveDcnPassword(pw);

  Con.println(F("Wi-Fi setup: settings saved, restarting into normal operation."));
  cfgSendPage(F("<h1>Saved</h1><div class='msg ok'>Settings saved. The board is restarting into normal "
                "operation and its Wi-Fi network will disappear. You can disconnect now.</div>"));
  cfgRebootPending = true;
  cfgRebootAtMs = millis() + 1500;
}

void cfgHandleExit() {
  Con.println(F("Wi-Fi setup: exit without saving, restarting."));
  cfgSendPage(F("<h1>No changes</h1><div class='msg ok'>Nothing was changed. The board is restarting "
                "into normal operation.</div>"));
  cfgRebootPending = true;
  cfgRebootAtMs = millis() + 1500;
}

// Anything else (including phones' captive-portal checks) goes to the form.
void cfgHandleNotFound() {
  cfgWeb.sendHeader("Location", "http://192.168.4.1/", true);
  cfgWeb.send(302, "text/plain", "");
}

void runConfigPortal() {
  char ssid[24];
  snprintf(ssid, sizeof(ssid), "SRS-ROIP-%02X%02X", macAddress[4], macAddress[5]);
  cfgApSsid = ssid;
  cfgApPass = cfgMakeApPassword();

  IPAddress apIp(192, 168, 4, 1);
  WiFi.mode(WIFI_AP);
  WiFi.softAPConfig(apIp, apIp, IPAddress(255, 255, 255, 0));
  bool ok = WiFi.softAP(cfgApSsid.c_str(), cfgApPass.c_str());

  Con.println(F("=========== WI-FI SETUP MODE ==========="));
  if (!ok) {
    Con.println(F("The Wi-Fi network failed to start -- restarting into normal operation."));
    cfgDisplay("Wi-Fi setup", "failed to start", "Restarting...", nullptr);
    delay(3000);
    ESP.restart();
  }
  Con.print(F("  Wi-Fi network:  "));
  Con.println(cfgApSsid);
  Con.print(F("  Password:       "));
  Con.println(cfgApPass);
  Con.println(F("  Join it from a phone or laptop; the setup page should open by itself,"));
  Con.println(F("  otherwise browse to http://192.168.4.1"));
  Con.println(F("  Press the mode button to leave without changes. Times out after 10 minutes."));
  Con.println(F("========================================"));

  cfgDns.start(53, "*", apIp);
  cfgWeb.on("/", HTTP_GET, cfgHandleRoot);
  cfgWeb.on("/save", HTTP_POST, cfgHandleSave);
  cfgWeb.on("/exit", HTTP_POST, cfgHandleExit);
  cfgWeb.onNotFound(cfgHandleNotFound);
  cfgWeb.begin();

  cfgLastActivityMs = millis();
  unsigned long lastScreenMs = 0;
  unsigned long lastBlinkMs = 0;
  int phase = 0;
  bool led = false;
  bool btnReleased = false;
  unsigned long btnLowSinceMs = 0;
  cfgShowScreen(phase);

  for (;;) {
    cfgDns.processNextRequest();
    cfgWeb.handleClient();
    unsigned long now = millis();

    if (cfgRebootPending && (long)(now - cfgRebootAtMs) >= 0) {
      WiFi.softAPdisconnect(true);
      ESP.restart();
    }
    if (now - cfgLastActivityMs > CONFIG_IDLE_TIMEOUT_MS) {
      Con.println(F("Wi-Fi setup mode timed out -- restarting into normal operation."));
      cfgDisplay("Setup timed out", "Restarting...", nullptr, nullptr);
      delay(1000);
      ESP.restart();
    }

    // Mode button: first release after the power-up hold arms it; the
    // next press (held 50 ms) leaves setup mode without changes.
    bool btn = (digitalRead(PIN_MODE_BTN) == LOW);
    if (!btn) {
      btnReleased = true;
      btnLowSinceMs = 0;
    } else if (btnReleased) {
      if (btnLowSinceMs == 0) btnLowSinceMs = now;
      else if (now - btnLowSinceMs >= 50) {
        Con.println(F("Mode button: leaving Wi-Fi setup mode without changes."));
        cfgDisplay("Leaving setup", "Restarting...", nullptr, nullptr);
        delay(500);
        WiFi.softAPdisconnect(true);
        ESP.restart();
      }
    }

    if (now - lastScreenMs >= 3000) { // alternates the LCD; harmless redraw on the OLED
      lastScreenMs = now;
      phase ^= 1;
      cfgShowScreen(phase);
    }
    if (now - lastBlinkMs >= 500) { // slow Status LED blink = setup mode
      lastBlinkMs = now;
      led = !led;
      ledSet(LED_NETWORK, led);
    }
    delay(2);
  }
}


// ============================================================================
// //linktest (v82) -- checks the link in order, each step building on the
// one before, and prints PASS / FAIL / WARN / SKIP with what to do:
//   1 Ethernet link          5 DNS name of the remote
//   2 This board's address   6 Remote site's router (ping; WARN only)
//   3 Gateway (ping, ARP)    7 Receiving from the remote (+ address check)
//   4 Internet (8.8.8.8)     8 Remote receiving us, audio, GPIO, serial
// Runs in the background (the pings take a few seconds); audio, DCN and the
// console keep working. Uses the //ping engine with its output switched off.
// ============================================================================
#define LT_IDLE       0
#define LT_GW_PING    1
#define LT_NET_PING   2
#define LT_REMOTE     3
#define LT_REMOTE_PING 4
#define LT_FINISH     5
uint8_t ltState = LT_IDLE;
uint8_t ltPass = 0, ltFail = 0, ltWarn = 0;
bool ltGatewayOk = false;
bool ltInternetOk = false;
char ltFirstFix[140] = "";

bool ltSync = false; // true while //linktest's first steps print as part of the command's own reply

void ltPrint(const char* line) {
  if (ltSync) Con.println(line);
  else consoleAsyncLine(line);
}

void ltResult(const char* tag, const char* item, const char* detail, const char* fix) {
  char line[200];
  snprintf(line, sizeof(line), "  [%s] %-24s %s", tag, item, detail);
  ltPrint(line);
  if (fix && fix[0]) {
    snprintf(line, sizeof(line), "         -> %s", fix);
    ltPrint(line);
  }
  if (strcmp(tag, "PASS") == 0) ltPass++;
  else if (strcmp(tag, "FAIL") == 0) {
    ltFail++;
    if (ltFirstFix[0] == 0 && fix) strncpy(ltFirstFix, fix, sizeof(ltFirstFix) - 1);
  } else if (strcmp(tag, "WARN") == 0) ltWarn++;
}

void linkTestStart() {
  if (ltState != LT_IDLE) {
    Con.println(F("A link test is already running."));
    return;
  }
  if (pingState != PING_IDLE) {
    Con.println(F("A ping is running -- wait for it to finish (or //ping,stop), then //linktest."));
    return;
  }
  ltPass = ltFail = ltWarn = 0;
  ltGatewayOk = ltInternetOk = false;
  ltFirstFix[0] = 0;
  Con.println(F("--- Link test (takes about 10 s; audio keeps working) ---"));
  char d[100];
  ltSync = true;
  linkTestFirstSteps(d, sizeof(d));
  ltSync = false;
}

void linkTestFirstSteps(char* d, size_t dn) {

  // 1. Ethernet
  if (!ethernetLinkOk()) {
    ltResult("FAIL", "Ethernet link", "no link", "Check the cable, the switch port, and that the switch is powered.");
    ltResult("SKIP", "Everything else", "needs an Ethernet link", nullptr);
    ltState = LT_FINISH;
    return;
  }
  ltResult("PASS", "Ethernet link", "up", nullptr);

  // 2. Address
  IPAddress me = Ethernet.localIP(), gw = Ethernet.gatewayIP(), mask = Ethernet.subnetMask();
  snprintf(d, dn, "%s / %s, gateway %s (%s)", me.toString().c_str(), mask.toString().c_str(),
           gw.toString().c_str(), !useDhcp ? "static" : (dhcpLeaseActive ? "DHCP" : "DHCP failed, static fallback"));
  if (me == IPAddress(0, 0, 0, 0)) {
    ltResult("FAIL", "This board's address", "none", "Set an address with //setup.");
    ltState = LT_FINISH;
    return;
  }
  if (((uint32_t)me & (uint32_t)mask) != ((uint32_t)gw & (uint32_t)mask)) {
    ltResult("FAIL", "This board's address", d, "The gateway isn't on this board's network -- check //netmask and //gateway (or //setup).");
  } else {
    ltResult("PASS", "This board's address", d, nullptr);
  }

  // 3. Gateway -- ping it (quietly)
  pingQuiet = true;
  if (netPingStart(gw.toString(), 2, false, 0, 0)) {
    ltState = LT_GW_PING;
  } else {
    pingQuiet = false;
    ltResult("FAIL", "Gateway", "couldn't start the test", nullptr);
    ltState = LT_FINISH;
  }
}

// Called every pass.
void serviceLinkTest() {
  if (ltState == LT_IDLE) return;
  if (pingState != PING_IDLE) return; // a test ping is still running
  char d[120];

  if (ltState == LT_GW_PING) {
    pingQuiet = false;
    IPAddress gw = Ethernet.gatewayIP();
    if (pingRecv > 0) {
      snprintf(d, sizeof(d), "%s answers (%lu ms)", gw.toString().c_str(), (unsigned long)(pingRttSum / pingRecv));
      ltResult("PASS", "Gateway", d, nullptr);
      ltGatewayOk = true;
    } else if (pingArpFails < pingSent) {
      snprintf(d, sizeof(d), "%s is there but doesn't answer ping", gw.toString().c_str());
      ltResult("PASS", "Gateway", d, nullptr);
      ltGatewayOk = true;
    } else {
      snprintf(d, sizeof(d), "%s doesn't answer", gw.toString().c_str());
      ltResult("FAIL", "Gateway", d, "Wrong gateway, netmask or IP address for this site -- compare //net with the router, or run //setup.");
    }
    if (ltGatewayOk) {
      pingQuiet = true;
      if (netPingStart("8.8.8.8", 3, false, 0, 0)) { ltState = LT_NET_PING; return; }
      pingQuiet = false;
    } else {
      ltResult("SKIP", "Internet", "needs the gateway", nullptr);
    }
    ltState = LT_REMOTE;
    return;
  }

  if (ltState == LT_NET_PING) {
    pingQuiet = false;
    if (pingRecv > 0) {
      snprintf(d, sizeof(d), "8.8.8.8 answers (%lu ms)", (unsigned long)(pingRttSum / pingRecv));
      ltResult("PASS", "Internet", d, nullptr);
      ltInternetOk = true;
    } else {
      ltResult("FAIL", "Internet", "no reply from 8.8.8.8",
               "The router has no working internet connection -- check its WAN/ISP status.");
    }
    ltState = LT_REMOTE;
    return;
  }

  if (ltState == LT_REMOTE) {
    // 5. DNS
    if (peerHost.length() > 0) {
      if (!ltGatewayOk) {
        ltResult("SKIP", "Remote's DNS name", "needs the gateway", nullptr);
      } else if (resolvePeerHost(false)) {
        snprintf(d, sizeof(d), "%s -> %s", peerHost.c_str(), peerIP.toString().c_str());
        ltResult("PASS", "Remote's DNS name", d, nullptr);
      } else {
        snprintf(d, sizeof(d), "%s doesn't resolve (DNS server %s)", peerHost.c_str(), Ethernet.dnsServerIP().toString().c_str());
        ltResult("FAIL", "Remote's DNS name", d, "Check the name's spelling (//remoteip), or set a DNS server with //dns,8.8.8.8.");
      }
    }
    if (peerIP == IPAddress(0, 0, 0, 0)) {
      ltResult("FAIL", "Remote address", "not set", "Set the other site's public address or DNS name with //setup.");
      ltState = LT_FINISH;
      return;
    }
    // 6. Remote site's router -- informational
    if (ltInternetOk) {
      pingQuiet = true;
      if (netPingStart(peerIP.toString(), 2, false, 0, 0)) { ltState = LT_REMOTE_PING; return; }
      pingQuiet = false;
    }
    ltState = LT_FINISH;
    return;
  }

  if (ltState == LT_REMOTE_PING) {
    pingQuiet = false;
    if (pingRecv > 0) {
      snprintf(d, sizeof(d), "%s answers ping (%lu ms)", peerIP.toString().c_str(), (unsigned long)(pingRttSum / pingRecv));
      ltResult("PASS", "Remote site's router", d, nullptr);
    } else {
      snprintf(d, sizeof(d), "%s doesn't answer ping", peerIP.toString().c_str());
      ltResult("WARN", "Remote site's router", d, "Many routers ignore ping, so this alone isn't a fault.");
    }
    ltState = LT_FINISH;
    return;
  }

  // LT_FINISH: the link checks, then the summary.
  ltState = LT_IDLE;
  if (ltGatewayOk && peerIP != IPAddress(0, 0, 0, 0)) {
    uint8_t we = weHearFlags();
    bool known = peerHearsKnown();
    uint8_t peer = peerHearsFlags;
    if (we & HEARS_HEARTBEAT) {
      ltResult("PASS", "Receiving from remote", "heartbeat arriving", nullptr);
      if (hbFromIP != IPAddress(0, 0, 0, 0) && hbFromIP != peerIP) {
        snprintf(d, sizeof(d), "the remote is at %s, this board sends to %s", hbFromIP.toString().c_str(), peerIP.toString().c_str());
        ltResult("FAIL", "Remote address", d, peerHost.length() > 0
                 ? "The remote's DNS name is out of date -- check its dynamic DNS updater."
                 : "Update the remote's address with //remoteip.");
      }
    } else {
      snprintf(d, sizeof(d), "UDP %u: nothing arriving", (unsigned)heartbeatUdpPort);
      ltResult("FAIL", "Receiving from remote", d,
               "Check the remote is on, that its //remoteip is this site's public address, and that UDP 7300-7302 are forwarded to this board on THIS site's router.");
    }
    if (known) {
      if (peer & HEARS_HEARTBEAT) ltResult("PASS", "Remote receiving us", "heartbeat arriving there", nullptr);
      else ltResult("FAIL", "Remote receiving us", "nothing arriving there",
                    "Forward UDP 7300-7302 to the remote board on the REMOTE site's router.");
      snprintf(d, sizeof(d), "from remote: %s, to remote: %s", (we & HEARS_AUDIO) ? "yes" : "NO", (peer & HEARS_AUDIO) ? "yes" : "NO");
      ltResult(((we & HEARS_AUDIO) && (peer & HEARS_AUDIO)) ? "PASS" : "FAIL", "Audio (UDP 7300)", d,
               ((we & HEARS_AUDIO) && (peer & HEARS_AUDIO)) ? nullptr : "Check UDP 7300 is forwarded on the router of the side that isn't receiving.");
      snprintf(d, sizeof(d), "from remote: %s, to remote: %s", (we & HEARS_GPIO) ? "yes" : "NO", (peer & HEARS_GPIO) ? "yes" : "NO");
      ltResult(((we & HEARS_GPIO) && (peer & HEARS_GPIO)) ? "PASS" : "FAIL", "GPIO (UDP 7302)", d,
               ((we & HEARS_GPIO) && (peer & HEARS_GPIO)) ? nullptr : "Check UDP 7302 is forwarded on the router of the side that isn't receiving.");
    } else if (we & HEARS_HEARTBEAT) {
      ltResult("SKIP", "Remote receiving us", "the remote's firmware doesn't report it (older than v72)", nullptr);
    }
  }
  if (dcnClient.connected() && dcnAuthenticated && !dcnWaitingForAuth) {
    ltResult("PASS", "Serial (TCP 7303)", dcnWeDialed ? "connected, we dialed out" : "connected, the remote dialed in", nullptr);
  } else if (dcnClient.connected()) {
    ltResult("FAIL", "Serial (TCP 7303)", "connected, password not accepted",
             "Set the same //setpassword on both boards (it is case-sensitive).");
  } else {
    ltResult("FAIL", "Serial (TCP 7303)", "not connected",
             "Forward TCP 7303 to the board at one site or both; //connect retries at once.");
  }

  char sum[200];
  snprintf(sum, sizeof(sum), "--- %u passed, %u failed, %u warning(s) ---", ltPass, ltFail, ltWarn);
  consoleAsyncLine(sum);
  if (ltFail == 0) consoleAsyncLine("Everything checked is working.");
  else {
    snprintf(sum, sizeof(sum), "Fix first: %s", ltFirstFix);
    consoleAsyncLine(sum);
  }
}


// ============================================================================
// //looptest (v83) -- echo test on each UDP stream. This board sends 20
// small test packets on each of the audio, heartbeat and GPIO ports; the
// remote sends each one straight back. For each stream it reports how many
// reached the remote, how many came back, the round-trip time and jitter.
// That separates "this direction" from "that direction" for each port.
//
// Test packet (11 bytes): 0xE0, 'Q' (request) or 'R' (reply), test id,
// sequence (2), sender's millis() (4), and in a reply how many requests of
// this test the remote has received so far (2). 0xE0 can't be mistaken for
// audio (unknown type: older firmware drops it), a heartbeat ('H') or a
// GPIO state (bits 0-1). Even so, GPIO-port tests are only sent to a remote
// running v83 or later -- older firmware would read one as a GPIO state.
// ============================================================================
const int LT_ECHO_COUNT = 20;
const unsigned long LT_ECHO_SPACING_MS = 50;
const unsigned long LT_ECHO_WAIT_MS = 1500;    // after the last request
const int ECHO_CH = 3;                         // 0 audio, 1 heartbeat, 2 GPIO
uint8_t echoTestId = 0;
bool echoRunning = false;
int echoSent = 0;
unsigned long echoNextMs = 0, echoLastSentMs = 0;
uint16_t echoBack[ECHO_CH];
uint16_t echoRemoteRx[ECHO_CH];
uint32_t echoRttSum[ECHO_CH], echoRttMin[ECHO_CH], echoRttMax[ECHO_CH], echoJitSum[ECHO_CH];
int32_t echoLastRtt[ECHO_CH];
uint8_t echoRespTestId[ECHO_CH] = { 0xFF, 0xFF, 0xFF };   // responder: test being counted
uint16_t echoRespCount[ECHO_CH] = { 0, 0, 0 };

EthernetUDP &echoSock(int ch) { return ch == 0 ? audioUdp : (ch == 1 ? heartbeatUdp : gpioUdp); }
uint16_t echoPort(int ch) { return ch == 0 ? audioUdpPort : (ch == 1 ? heartbeatUdpPort : gpioUdpPort); }

// Handles a test packet already read into buf (len bytes) on channel ch.
void echoHandle(int ch, const uint8_t* buf, int len, IPAddress from, uint16_t fromPort) {
  if (len < ECHO_LEN || buf[0] != ECHO_MARK) return;
  if (buf[1] == 'Q') {
    if (buf[2] != echoRespTestId[ch]) { echoRespTestId[ch] = buf[2]; echoRespCount[ch] = 0; }
    if (echoRespCount[ch] < 65535) echoRespCount[ch]++;
    uint8_t r[ECHO_LEN];
    memcpy(r, buf, ECHO_LEN);
    r[1] = 'R';
    r[9] = echoRespCount[ch] >> 8;
    r[10] = echoRespCount[ch] & 0xFF;
    EthernetUDP &u = echoSock(ch);
    u.beginPacket(from, fromPort);   // straight back to where it came from
    u.write(r, ECHO_LEN);
    u.endPacket();
    brCount(ch == 0 ? BR_AUDIO : (ch == 1 ? BR_HB : BR_GPIO), true, ECHO_LEN, BR_UDP_HDR);
  } else if (buf[1] == 'R' && echoRunning && buf[2] == echoTestId) {
    uint32_t t0 = ((uint32_t)buf[5] << 24) | ((uint32_t)buf[6] << 16) | ((uint32_t)buf[7] << 8) | buf[8];
    int32_t rtt = (int32_t)(millis() - t0);
    if (rtt < 0) rtt = 0;
    echoBack[ch]++;
    uint16_t rc = ((uint16_t)buf[9] << 8) | buf[10];
    if (rc > echoRemoteRx[ch]) echoRemoteRx[ch] = rc;
    echoRttSum[ch] += rtt;
    if ((uint32_t)rtt < echoRttMin[ch]) echoRttMin[ch] = rtt;
    if ((uint32_t)rtt > echoRttMax[ch]) echoRttMax[ch] = rtt;
    if (echoLastRtt[ch] >= 0) echoJitSum[ch] += (uint32_t)abs(rtt - echoLastRtt[ch]);
    echoLastRtt[ch] = rtt;
  }
}

void loopTestStart() {
  if (echoRunning) { Con.println(F("A loop test is already running.")); return; }
  if (peerIP == IPAddress(0, 0, 0, 0)) { Con.println(F("Refused: no remote address set (//setup).")); return; }
  if (!ethernetLinkOk()) { Con.println(F("Refused: no Ethernet link.")); return; }
  if (!isLinkAlive() || peerFwVersion < 83) {
    if (!isLinkAlive()) Con.println(F("Refused: the remote isn't being heard, so its firmware version is unknown. //linktest checks why."));
    else {
      Con.print(F("Refused: the remote runs "));
      if (peerFwVersion == 0) Con.print(F("firmware older than v82"));
      else { Con.print(F("v")); Con.print(peerFwVersion); }
      Con.println(F("; the loop test needs v83 or later at both ends."));
    }
    return;
  }
  echoTestId++;
  if (echoTestId == 0xFF) echoTestId = 0;
  for (int c = 0; c < ECHO_CH; c++) {
    echoBack[c] = echoRemoteRx[c] = 0;
    echoRttSum[c] = echoRttMax[c] = echoJitSum[c] = 0;
    echoRttMin[c] = 0xFFFFFFFF;
    echoLastRtt[c] = -1;
  }
  echoSent = 0;
  echoNextMs = millis();
  echoRunning = true;
  Con.print(F("Loop test: "));
  Con.print(LT_ECHO_COUNT);
  Con.println(F(" test packets on each stream to the remote and back (about 3 s)..."));
}

void serviceLoopTest() {
  if (!echoRunning) return;
  unsigned long now = millis();
  if (echoSent < LT_ECHO_COUNT) {
    if ((long)(now - echoNextMs) < 0) return;
    echoNextMs += LT_ECHO_SPACING_MS;
    uint8_t q[ECHO_LEN] = { ECHO_MARK, 'Q', echoTestId, (uint8_t)(echoSent >> 8), (uint8_t)(echoSent & 0xFF),
                            (uint8_t)(now >> 24), (uint8_t)(now >> 16), (uint8_t)(now >> 8), (uint8_t)now, 0, 0 };
    for (int c = 0; c < ECHO_CH; c++) udpSendToPeer(echoSock(c), echoPort(c), q, ECHO_LEN);
    echoSent++;
    echoLastSentMs = now;
    return;
  }
  if (now - echoLastSentMs < LT_ECHO_WAIT_MS) return;
  echoRunning = false;

  const char* names[ECHO_CH] = { "Audio", "Heartbeat", "GPIO" };
  char line[160];
  consoleAsyncLine("--- Loop test: sent / reached remote / came back, round trip min/avg/max, jitter ---");
  bool anyProblem = false;
  for (int c = 0; c < ECHO_CH; c++) {
    char rt[48] = "";
    if (echoBack[c] > 0) {
      snprintf(rt, sizeof(rt), "%lu/%lu/%lu ms, jitter %lu ms", (unsigned long)echoRttMin[c],
               (unsigned long)(echoRttSum[c] / echoBack[c]), (unsigned long)echoRttMax[c],
               (unsigned long)(echoBack[c] > 1 ? echoJitSum[c] / (echoBack[c] - 1) : 0));
    }
    snprintf(line, sizeof(line), "  %-10s UDP %-5u %2d / %s / %2u   %s", names[c], (unsigned)echoPort(c), echoSent,
             echoBack[c] > 0 ? String(echoRemoteRx[c]).c_str() : "?", echoBack[c], rt);
    consoleAsyncLine(line);
    if (echoBack[c] == 0) {
      anyProblem = true;
      snprintf(line, sizeof(line), "             nothing came back: UDP %u is blocked in one direction or both -- check its forward on each router.",
               (unsigned)echoPort(c));
      consoleAsyncLine(line);
    } else if (echoRemoteRx[c] < echoSent || echoBack[c] < echoRemoteRx[c]) {
      anyProblem = true;
      snprintf(line, sizeof(line), "             lost %d on the way there, %d on the way back",
               echoSent - echoRemoteRx[c], echoRemoteRx[c] - echoBack[c]);
      consoleAsyncLine(line);
    }
  }
  consoleAsyncLine(anyProblem ? "Some test packets were lost -- see above." : "No loss on any stream.");
}

// ============================================================================
// //report (v82) -- everything support needs, in one block to copy and
// email. The link password is hidden. ~10 kB at 115200 baud: the console
// buffer fills, so loop() waits about a second while it prints -- audio
// passing at that moment will break up briefly.
// ============================================================================
void printSupportReport() {
  char v[64];
  Con.println(F("=============== ROIP SUPPORT REPORT -- copy from here ==============="));
  Con.print(F("Firmware   "));
  Con.println(FIRMWARE_VERSION);
  fmtUptime(v, sizeof(v), millis());
  Con.print(F("Uptime     "));
  Con.println(v);
  Con.print(F("Started by "));
  Con.println(resetReasonText(bootResetReason));
  Con.print(F("Unexpected restarts since factory reset: "));
  Con.println(unexpectedRestarts);
  Con.print(F("Free heap  "));
  Con.print(ESP.getFreeHeap());
  Con.print(F(" bytes, loop stack low-water "));
  Con.print(uxTaskGetStackHighWaterMark(NULL));
  Con.println(F(" bytes"));
  Con.println();
  printSimpleStatus();
  Con.println();
  printLinkStatus();
  Con.println();
  conMaskPassword = true;
  printNetStatus();
  conMaskPassword = false;
  Con.println();
  printBitrateStatus();
  Con.println();
  printFilterStatus();
  Con.println();
  printFaultLog();
  Con.println(F("=============== END OF ROIP SUPPORT REPORT ==============="));
}

// ============================================================================
// MAIN LOOP
// ============================================================================

// ----------------------------------------------------------------------
// TEMPORARY DIAGNOSTIC (v48) -- v47's 100ms-per-call threshold was tuned
// for the earlier Ethernet-down stall (multi-second) and is far too
// coarse here. The reported symptom (buzzing that outlasts the DCN
// burst by several seconds) plus a code comment found nearby describing
// a past, related bug -- skipping i2s_write() when the jitter buffer
// dipped low caused a "buzzy onset" when I2S resumed from starvation --
// points at serviceJitterPlayout()'s 10ms cadence, not any single call
// taking a dramatic amount of time. Repeated SMALL delays (well under
// 100ms each) from DCN traffic competing for loop() could still wreck a
// 10ms clock and would have been invisible to v47. This build measures
// two things: (1) each function's own duration at a much lower 15ms
// threshold, and (2) the actual wall-clock period of the full loop()
// iteration, which is what really governs whether the audio cadence is
// being honored.
// ----------------------------------------------------------------------
const unsigned long LOOP_STALL_WARN_MS = 15;
const unsigned long LOOP_PERIOD_WARN_MS = 15; // target is ~10ms; flag any pass that blows past it
UBaseType_t lastReportedStackWatermark = UINT32_MAX; // see stack watermark check in loop() below


// ============================================================================
// v103: FIRMWARE UPDATE OVER THE NETWORK
// ============================================================================
// //fwupdate,<url>,<size>,<sha256>[,force]   (the hub sends it; size and sha256
//   optional when typed on the USB console)
// //fwstatus   state, progress, slots, what happened to the last update
// //fwcancel   stop a download
// //fwconfirm  keep a firmware that's on trial now (normally automatic)
// //fwrollback,confirm   boot the other slot's firmware
// //partitions the flash layout
//
// How a download runs: serviceFwUpdate() (every loop pass) connects, sends
// one HTTP/1.0 GET, reads the headers, then copies what has arrived (at most
// FWU_CHUNK bytes per pass) into the other app slot with Update.write(), so
// audio, heartbeats and hub commands keep running and the hub can follow the
// progress with //fwstatus. At the end: size, marker and SHA-256 must all be
// right, or Update.abort() leaves the slot unused. When they are,
// Update.end() makes it the boot slot, the trial record goes into NVS, and
// the board reboots 3 s later.
//
// The trial (otaBootCheck() at boot, serviceOtaTrial() after): the new
// firmware counts its boots; a 4th boot without confirmation, or 10 minutes
// without the link up, sends the board back to the old slot. 30 s of a
// working link to the hub/box (secure session and heartbeats) confirms it.
// With the bootloader's own rollback compiled in (Arduino-ESP32 has it), a
// crash before confirmation also goes straight back to the old firmware.
//
// Settings: an update writes only the other app slot -- NVS (the "roip"
// namespace) is a separate partition, so passwords, addresses, audio
// settings and the rest stay exactly as they are. //export prints them as
// //import lines as a backup for a USB re-flash that erases the chip.
// ----------------------------------------------------------------------------

#include <Update.h>
#include <esp_ota_ops.h>
#include <esp_partition.h>
#include <mbedtls/sha256.h>
#include <nvs.h>

#define FWU_CHUNK 2048
const unsigned long FWU_DATA_TIMEOUT_MS = 20000;
const unsigned long FWU_TOTAL_TIMEOUT_MS = 600000;

#if defined(CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE) || defined(CONFIG_APP_ROLLBACK_ENABLE)
#define FWU_BOOTLOADER_ROLLBACK 1
// Arduino-ESP32: return true and the core leaves a new image "pending verify"
// at boot, for this sketch to confirm (otaConfirm) or reject (otaRollback).
extern "C" bool verifyRollbackLater() { return true; }
#else
#define FWU_BOOTLOADER_ROLLBACK 0
#endif

void fwuLog(const String &s) {
  String t = "[FW] " + s;
  consoleAsyncLine(t.c_str());
}

void fwuFreeSha() {
  if (fwuSha) {
    mbedtls_sha256_free((mbedtls_sha256_context*)fwuSha);
    free(fwuSha);
    fwuSha = nullptr;
  }
}

void fwuFail(const String &why) {
  if (fwuState == FWU_BODY || fwuState == FWU_HEADERS) Update.abort();
  fwuClient.stop();
  fwuFreeSha();
  fwuError = why;
  fwuState = FWU_FAILED;
  fwuFailedAtMs = millis();         // v105: shown on the display for 30 s
  fwuLog("update failed: " + why + " -- the running firmware stays");
}

// http://host[:port]/path
bool fwuParseUrl(const String &url, String &host, uint16_t &port, String &path) {
  String u = url;
  if (u.startsWith("https://")) return false;      // no TLS here: integrity comes from the SHA-256 the hub sent
  if (u.startsWith("http://")) u = u.substring(7);
  int slash = u.indexOf('/');
  if (slash <= 0) return false;
  String hp = u.substring(0, slash);
  path = u.substring(slash);
  port = 80;
  int colon = hp.lastIndexOf(':');
  if (colon > 0) {
    long p = hp.substring(colon + 1).toInt();
    if (p < 1 || p > 65535) return false;
    port = (uint16_t)p;
    hp = hp.substring(0, colon);
  }
  host = hp;
  return host.length() > 0 && path.length() > 1;
}

bool fwuIsHex64(const String &s) {
  if (s.length() != 64) return false;
  for (unsigned int i = 0; i < s.length(); i++) if (!isxdigit((unsigned char)s.charAt(i))) return false;
  return true;
}

// "<url>[,<size>[,<sha256>[,force]]]"
void fwuStart(const String &args, bool fromHub) {
  if (fwuState == FWU_CONNECT || fwuState == FWU_HEADERS || fwuState == FWU_BODY) {
    Con.println(F("Refused: a firmware download is already running (//fwstatus, //fwcancel)."));
    return;
  }
  if (otaTrial) {
    Con.println(F("Refused: this firmware is still on trial -- wait until it's confirmed (//fwstatus) or //fwconfirm it first."));
    return;
  }
  String parts[4];
  int n = 0, from = 0;
  while (n < 4) {
    int c = args.indexOf(',', from);
    parts[n++] = (c < 0 ? args.substring(from) : args.substring(from, c));
    parts[n - 1].trim();
    if (c < 0) break;
    from = c + 1;
  }
  String url = parts[0];
  uint32_t size = (n > 1 && parts[1].length() && parts[1] != "-") ? (uint32_t)strtoul(parts[1].c_str(), nullptr, 10) : 0;
  String sha = (n > 2 && parts[2] != "-") ? parts[2] : String("");
  sha.toLowerCase();
  bool force = (n > 3 && parts[3].equalsIgnoreCase("force"));
  String host, path;
  uint16_t port;
  if (!fwuParseUrl(url, host, port, path)) {
    Con.println(F("Refused: the address must be http://server[:port]/path (https isn't supported; the SHA-256 checks the file)."));
    return;
  }
  if (sha.length() && !fwuIsHex64(sha)) { Con.println(F("Refused: the SHA-256 must be 64 hex digits.")); return; }
  if (fromHub && (!sha.length() || !size)) { Con.println(F("Refused: from the hub, the size and SHA-256 are required.")); return; }
  const esp_partition_t* next = esp_ota_get_next_update_partition(NULL);
  if (!next) {
    Con.println(F("Refused: this board's partition table has no second app slot, so it can't update over the network."));
    Con.println(F("Flash it once by USB with the OTA partition table (see //partitions); settings are kept."));
    return;
  }
  if (size && size > next->size) {
    Con.print(F("Refused: the file (")); Con.print(size); Con.print(F(" bytes) is bigger than the app slot (")); Con.print(next->size); Con.println(F(" bytes)."));
    return;
  }
  if (!ethernetLinkOk()) { Con.println(F("Refused: no Ethernet link.")); return; }
  fwuUrl = url; fwuHost = host; fwuPort = port; fwuPath = path;
  fwuWantSize = size; fwuWantSha = sha; fwuForce = force; fwuFromHub = fromHub;
  fwuGot = 0; fwuContentLen = 0; fwuError = ""; fwuFoundVer = ""; fwuMarkerOk = false;
  fwuHdrLine = ""; fwuHttpStatus = 0; fwuTailLen = 0;
  fwuStartMs = millis(); fwuLastDataMs = fwuStartMs;
  fwuState = FWU_CONNECT;
  Con.print(F("Firmware download starting: ")); Con.println(url);
  Con.print(F("Writing to slot ")); Con.print(next->label);
  Con.println(F("; the running firmware and all settings stay as they are. //fwstatus shows progress."));
  if (!sha.length()) Con.println(F("Note: no SHA-256 given, so only the image's own checks apply."));
}

// look for "SRSFWID:<product>:<version>:" in what just arrived (plus the end of the last chunk)
void fwuScanMarker(const uint8_t* buf, int len) {
  if (fwuMarkerOk) return;
  static const char head[] = { 'S','R','S','F','W','I','D',':' };   // spelled out so the scan code isn't a second marker
  static uint8_t win[sizeof(fwuTail) + FWU_CHUNK];
  int wl = 0;
  memcpy(win, fwuTail, fwuTailLen); wl = fwuTailLen;
  memcpy(win + wl, buf, len); wl += len;
  for (int i = 0; i + 8 < wl; i++) {
    if (memcmp(win + i, head, 8) != 0) continue;
    int j = i + 8, k = 0;
    char prod[16], ver[12];
    while (j < wl && k < 15 && win[j] != ':' && isalnum(win[j])) prod[k++] = (char)win[j++];
    prod[k] = 0;
    if (j >= wl || win[j] != ':' || k == 0) continue;
    j++; k = 0;
    while (j < wl && k < 11 && isdigit(win[j])) ver[k++] = (char)win[j++];
    ver[k] = 0;
    if (j >= wl || win[j] != ':' || k == 0) continue;
    if (strcmp(prod, FW_PRODUCT) != 0) { fwuFoundVer = String("product ") + prod; return; }
    fwuFoundVer = ver;
    fwuMarkerOk = true;
    return;
  }
  int keep = wl < (int)sizeof(fwuTail) ? wl : (int)sizeof(fwuTail);
  memcpy(fwuTail, win + wl - keep, keep);
  fwuTailLen = keep;
}

void fwuFinish() {
  fwuClient.stop();
  if (fwuWantSize && fwuGot != fwuWantSize) { fwuFail(String("got ") + fwuGot + " bytes, expected " + fwuWantSize); return; }
  if (fwuContentLen && fwuGot != fwuContentLen) { fwuFail(String("the connection closed early (") + fwuGot + " of " + fwuContentLen + " bytes)"); return; }
  if (!fwuMarkerOk && fwuFoundVer.startsWith("product ")) { fwuFail("that file is firmware for another " + fwuFoundVer.substring(8) + ", not a ROIP device"); return; }
  if (!fwuMarkerOk && !fwuForce) { fwuFail("no ROIP firmware marker in the file (firmware before v103, or not ROIP firmware); the hub can force it"); return; }
  uint8_t dig[32];
  mbedtls_sha256_finish((mbedtls_sha256_context*)fwuSha, dig);
  fwuFreeSha();
  char hex[65];
  for (int i = 0; i < 32; i++) snprintf(hex + i * 2, 3, "%02x", dig[i]);
  if (fwuWantSha.length() && fwuWantSha != String(hex)) { fwuFail("SHA-256 doesn't match (file damaged or changed)"); return; }
  if (!Update.end(true)) { fwuState = FWU_FAILED; fwuFailedAtMs = millis(); fwuError = String("image check failed: ") + Update.errorString(); fwuLog("update failed: " + fwuError); return; }
  const esp_partition_t* run = esp_ota_get_running_partition();
  prefs.begin("roip", false);
  prefs.putUChar("otapend", 1);
  prefs.putUChar("otatry", 0);
  prefs.putString("otaprev", run ? run->label : "");
  prefs.putString("otaold", FW_VERSION_NUM);
  prefs.putString("otanew", fwuMarkerOk ? fwuFoundVer : String("?"));
  prefs.remove("otares");
  prefs.end();
  fwuState = FWU_READY;
  fwuRebootAtMs = millis() + 3000;
  if (fwuRebootAtMs == 0) fwuRebootAtMs = 1;
  fwuLog(String("firmware v") + (fwuMarkerOk ? fwuFoundVer : String("?")) + " written and checked (" + fwuGot + " bytes, SHA-256 " + String(hex).substring(0, 12) + "...) -- rebooting into it in 3 s, on trial");
}

void serviceFwUpdate() {
  if (fwuRebootAtMs && (long)(millis() - fwuRebootAtMs) >= 0) {
    fwuRebootAtMs = 0;
    fwuLog("rebooting into the new firmware");
    delay(100);
    ESP.restart();
  }
  if (fwuState != FWU_CONNECT && fwuState != FWU_HEADERS && fwuState != FWU_BODY) return;
  unsigned long now = millis();
  if (now - fwuStartMs > FWU_TOTAL_TIMEOUT_MS) { fwuFail("took longer than 10 minutes"); return; }
  if (fwuState == FWU_CONNECT) {
    IPAddress ip;
    if (!ip.fromString(fwuHost)) {
      DNSClient dns;
      dns.begin(Ethernet.dnsServerIP());
      if (dns.getHostByName(fwuHost.c_str(), ip, DNS_TIMEOUT_MS) != 1 || ip == IPAddress(0, 0, 0, 0)) { fwuFail("can't look up " + fwuHost); return; }
    }
    esp_task_wdt_reset();
    fwuClient.setConnectionTimeout(3000);
    if (!fwuClient.connect(ip, fwuPort)) { fwuFail("can't connect to " + fwuHost + ":" + fwuPort + " (server down, firewall, or no free network socket)"); return; }
    String req = "GET " + fwuPath + " HTTP/1.0\r\nHost: " + fwuHost + "\r\nUser-Agent: SRS-ROIP/" FW_VERSION_NUM " " + dcnUuid() + "\r\nConnection: close\r\n\r\n";
    fwuClient.write((const uint8_t*)req.c_str(), req.length());
    fwuState = FWU_HEADERS;
    fwuLastDataMs = millis();
    return;
  }
  int avail = fwuClient.available();
  if (avail <= 0) {
    if (!fwuClient.connected()) {
      if (fwuState == FWU_BODY) fwuFinish();
      else fwuFail("the server closed the connection");
      return;
    }
    if (now - fwuLastDataMs > FWU_DATA_TIMEOUT_MS) fwuFail("no data for 20 s");
    return;
  }
  fwuLastDataMs = now;
  if (fwuState == FWU_HEADERS) {
    // one header line at a time, a bounded number of bytes per pass
    for (int budget = 512; budget > 0 && fwuClient.available() > 0; budget--) {
      char c = (char)fwuClient.read();
      if (c == '\r') continue;
      if (c != '\n') { if (fwuHdrLine.length() < 200) fwuHdrLine += c; continue; }
      if (fwuHttpStatus == 0) {                    // status line: HTTP/1.x 200 OK
        int sp = fwuHdrLine.indexOf(' ');
        fwuHttpStatus = sp > 0 ? fwuHdrLine.substring(sp + 1).toInt() : -1;
        if (fwuHttpStatus != 200) { fwuFail(String("the server answered ") + fwuHdrLine.substring(sp + 1)); return; }
      } else if (fwuHdrLine.length() == 0) {       // end of headers
        uint32_t size = fwuWantSize ? fwuWantSize : fwuContentLen;
        if (fwuWantSize && fwuContentLen && fwuContentLen != fwuWantSize) { fwuFail(String("the server's file is ") + fwuContentLen + " bytes, the hub expected " + fwuWantSize); return; }
        if (!Update.begin(size ? size : UPDATE_SIZE_UNKNOWN, U_FLASH)) { fwuFail(String("can't start writing: ") + Update.errorString()); return; }
        fwuSha = malloc(sizeof(mbedtls_sha256_context));
        if (!fwuSha) { fwuFail("out of memory"); return; }
        mbedtls_sha256_init((mbedtls_sha256_context*)fwuSha);
        mbedtls_sha256_starts((mbedtls_sha256_context*)fwuSha, 0);
        fwuState = FWU_BODY;
        fwuLog(String("downloading ") + (size ? String(size) + " bytes" : String("(size unknown)")) + " from " + fwuHost);
        return;
      } else {
        String h = fwuHdrLine;
        h.toLowerCase();
        if (h.startsWith("content-length:")) fwuContentLen = (uint32_t)strtoul(h.c_str() + 15, nullptr, 10);
      }
      fwuHdrLine = "";
    }
    return;
  }
  // FWU_BODY
  static uint8_t buf[FWU_CHUNK];
  int n = fwuClient.read(buf, avail < FWU_CHUNK ? avail : FWU_CHUNK);
  if (n <= 0) return;
  if (fwuWantSize && fwuGot + n > fwuWantSize) { fwuFail("the file is bigger than the hub said"); return; }
  if (fwuGot == 0 && buf[0] != 0xE9) { fwuFail("not an ESP32 firmware image (bad first byte)"); return; }
  fwuScanMarker(buf, n);
  if (!fwuMarkerOk && fwuFoundVer.startsWith("product ")) { fwuFail("that file is firmware for another " + fwuFoundVer.substring(8) + ", not a ROIP device"); return; }
  mbedtls_sha256_update((mbedtls_sha256_context*)fwuSha, buf, n);
  if (Update.write(buf, n) != (size_t)n) { fwuFail(String("flash write failed: ") + Update.errorString()); return; }
  fwuGot += n;
  if (fwuWantSize && fwuGot == fwuWantSize) fwuFinish();
}

const char* fwuStateName() {
  switch (fwuState) {
    case FWU_CONNECT: return "connecting";
    case FWU_HEADERS: return "connecting";
    case FWU_BODY:    return "downloading";
    case FWU_READY:   return "rebooting";
    case FWU_FAILED:  return "failed";
    default:          return otaTrial ? "trial" : "idle";
  }
}

// one key=value per line (roip-hub reads this), then nothing else
void printFwStatus() {
  const esp_partition_t* run = esp_ota_get_running_partition();
  const esp_partition_t* next = esp_ota_get_next_update_partition(NULL);
  Con.print(F("state=")); Con.println(fwuStateName());
  Con.print(F("fw=")); Con.println(FW_VERSION_NUM);
  Con.print(F("product=")); Con.println(F(FW_PRODUCT));
  Con.print(F("id=")); Con.println((const char*)SRS_FW_ID);   // v104: this reference keeps the marker in the image
  Con.print(F("running=")); Con.println(run ? run->label : "?");
  Con.print(F("other=")); Con.println(next ? next->label : "none");
  Con.print(F("slot_bytes=")); Con.println(next ? (unsigned long)next->size : 0UL);
  Con.print(F("ota=")); Con.println(next ? F("yes") : F("no (no second app slot)"));
  Con.print(F("rollback=")); Con.println(FWU_BOOTLOADER_ROLLBACK ? F("bootloader+firmware") : F("firmware"));
  Con.print(F("trial=")); Con.println(otaTrial ? F("yes") : F("no"));
  if (otaTrial) {
    Con.print(F("trial_s=")); Con.println(millis() / 1000UL);
    Con.print(F("trial_link_s=")); Con.println(otaTrialLinkSinceMs ? (millis() - otaTrialLinkSinceMs) / 1000UL : 0UL);
  }
  if (fwuState == FWU_BODY || fwuState == FWU_READY || fwuState == FWU_FAILED || fwuState == FWU_HEADERS || fwuState == FWU_CONNECT) {
    uint32_t total = fwuWantSize ? fwuWantSize : fwuContentLen;
    Con.print(F("got=")); Con.println((unsigned long)fwuGot);
    Con.print(F("total=")); Con.println((unsigned long)total);
    Con.print(F("pct=")); Con.println(total ? (unsigned long)((uint64_t)fwuGot * 100 / total) : 0UL);
    Con.print(F("new=")); Con.println(fwuFoundVer.length() ? fwuFoundVer : String("?"));
    Con.print(F("elapsed_s=")); Con.println((millis() - fwuStartMs) / 1000UL);
  }
  if (fwuError.length()) { Con.print(F("error=")); Con.println(fwuError); }
  prefs.begin("roip", true);
  String prevVer = prefs.getString("otaold", "");
  prefs.end();
  if (prevVer.length()) { Con.print(F("previous=")); Con.println(prevVer); }
  if (otaLastResult.length()) { Con.print(F("last=")); Con.println(otaLastResult); }
}

void printPartitions() {
  Con.println(F("--- Flash partitions ---"));
  const esp_partition_t* run = esp_ota_get_running_partition();
  esp_partition_iterator_t it = esp_partition_find(ESP_PARTITION_TYPE_ANY, ESP_PARTITION_SUBTYPE_ANY, NULL);
  while (it) {
    const esp_partition_t* p = esp_partition_get(it);
    char line[96];
    snprintf(line, sizeof(line), "  %-10s %s 0x%02x  0x%06lx  %5lu KB%s", p->label,
             p->type == ESP_PARTITION_TYPE_APP ? "app " : "data", p->subtype,
             (unsigned long)p->address, (unsigned long)(p->size / 1024), p == run ? "  <- running" : "");
    Con.println(line);
    it = esp_partition_next(it);
  }
  esp_partition_iterator_release(it);
  if (!esp_ota_get_next_update_partition(NULL)) {
    Con.println(F("No second app slot: network updates need a partition table with ota_0 and ota_1."));
    Con.println(F("Keep nvs at 0x9000 when changing it (one USB flash), and the settings survive."));
  }
}

// at boot, before anything else uses the network: is this a new image on trial,
// or did the board just come back from one?
void otaBootCheck() {
  const esp_partition_t* run = esp_ota_get_running_partition();
  prefs.begin("roip", false);
  uint8_t pend = prefs.getUChar("otapend", 0);
  String prev = prefs.getString("otaprev", "");
  String newVer = prefs.getString("otanew", "?");
  String oldVer = prefs.getString("otaold", "?");
  otaLastResult = prefs.getString("otares", "");
  if (!pend) { prefs.end(); return; }
  if (run && prev.length() && prev == run->label) {
    // back on the old slot: the bootloader rolled back a crash, or the trial gave up
    if (otaLastResult.length() == 0) otaLastResult = "rolled back to v" + oldVer + ": v" + newVer + " didn't start properly";
    prefs.putString("otares", otaLastResult);
    prefs.putUChar("otapend", 0);
    prefs.end();
    Con.print(F("[FW] ")); Con.println(otaLastResult);
    otaBootNoteUntilMs = millis() + 30000;   // v105: "rolled back" on the display for 30 s
    return;
  }
  uint8_t tries = prefs.getUChar("otatry", 0) + 1;
  prefs.putUChar("otatry", tries);
  prefs.end();
  if (tries > OTA_MAX_TRIES) {
    otaRollback(String("v") + FW_VERSION_NUM + " restarted " + (tries - 1) + " times without getting the link up");
    return;
  }
  otaTrial = true;
  Con.print(F("[FW] new firmware v" FW_VERSION_NUM " on trial (boot "));
  Con.print(tries); Con.print(F(" of ")); Con.print(OTA_MAX_TRIES);
  Con.println(F("): it's kept once the link is up for 30 s, otherwise the board goes back to the old one."));
}

void otaConfirm(const String &how) {
  esp_ota_mark_app_valid_cancel_rollback();      // harmless when the image isn't pending
  otaTrial = false;
  otaConfirmedAtMs = millis();      // v105: "Confirmed and kept" on the display for 15 s
  if (!otaConfirmedAtMs) otaConfirmedAtMs = 1;
  otaLastResult = String("confirmed v") + FW_VERSION_NUM + " (" + how + ")";
  prefs.begin("roip", false);
  prefs.putUChar("otapend", 0);
  prefs.putUChar("otatry", 0);
  prefs.putString("otares", otaLastResult);
  prefs.end();
  fwuLog(otaLastResult);
}

void otaRollback(const String &why) {
  const esp_partition_t* run = esp_ota_get_running_partition();
  prefs.begin("roip", false);
  String prev = prefs.getString("otaprev", "");
  String oldVer = prefs.getString("otaold", "?");
  prefs.end();
  const esp_partition_t* target = nullptr;
  if (prev.length()) target = esp_partition_find_first(ESP_PARTITION_TYPE_APP, ESP_PARTITION_SUBTYPE_ANY, prev.c_str());
  if (!target || target == run) target = esp_ota_get_next_update_partition(NULL);   // by hand: the other slot
  if (!target || target == run) { Con.println(F("[FW] can't roll back: no other app slot.")); return; }
  esp_app_desc_t d;
  if (esp_ota_get_partition_description(target, &d) != ESP_OK) {
    Con.print(F("[FW] can't roll back: slot ")); Con.print(target->label); Con.println(F(" has no valid firmware."));
    return;
  }
  String res = "rolled back to v" + oldVer + ": " + why;
  prefs.begin("roip", false);
  prefs.putString("otares", res);
  prefs.putUChar("otapend", 1);                  // the old firmware reports it at boot
  prefs.putString("otaprev", target->label);
  prefs.end();
  fwuLog(res + " -- rebooting into slot " + String(target->label));
  delay(200);
#if FWU_BOOTLOADER_ROLLBACK
  esp_ota_img_states_t st;
  if (esp_ota_get_state_partition(run, &st) == ESP_OK && st == ESP_OTA_IMG_PENDING_VERIFY) {
    esp_ota_mark_app_invalid_rollback_and_reboot();   // doesn't return when it works
  }
#endif
  if (esp_ota_set_boot_partition(target) != ESP_OK) { Con.println(F("[FW] can't select the old slot.")); return; }
  ESP.restart();
}

// every loop pass while on trial
void serviceOtaTrial() {
  if (!otaTrial) return;
  unsigned long now = millis();
  bool peerSet = !(peerIP == IPAddress(0, 0, 0, 0) && peerHost.length() == 0);
  bool linkOk = peerSet ? (isLinkAlive() && (!secOn() || secSess.up)) : ethernetLinkOk();
  if (linkOk) {
    if (!otaTrialLinkSinceMs) otaTrialLinkSinceMs = now ? now : 1;
    if (now - otaTrialLinkSinceMs >= OTA_CONFIRM_LINK_MS && now >= OTA_CONFIRM_MIN_UPTIME_MS) {
      otaConfirm(peerSet ? "link up" : "Ethernet up, no remote set");
      return;
    }
  } else otaTrialLinkSinceMs = 0;
  if (now > OTA_TRIAL_TIMEOUT_MS) otaRollback(String("v") + FW_VERSION_NUM + " didn't get the link up within 10 minutes");
}

// ---- settings backup: //export prints //import lines -----------------------
String exportEscape(const String &s) {
  String o;
  for (unsigned int i = 0; i < s.length(); i++) {
    char c = s.charAt(i);
    if (c < 33 || c > 126 || c == '%' || c == ',') { char h[4]; snprintf(h, sizeof(h), "%%%02X", (uint8_t)c); o += h; }
    else o += c;
  }
  return o;
}

String exportUnescape(const String &s) {
  String o;
  for (unsigned int i = 0; i < s.length(); i++) {
    char c = s.charAt(i);
    if (c == '%' && i + 2 < s.length() + 0 && isxdigit((unsigned char)s.charAt(i + 1)) && isxdigit((unsigned char)s.charAt(i + 2))) {
      char h[3] = { s.charAt(i + 1), s.charAt(i + 2), 0 };
      o += (char)strtol(h, nullptr, 16);
      i += 2;
    } else o += c;
  }
  return o;
}

bool exportSkipKey(const char* k) {
  return !strncmp(k, "ota", 3) || !strcmp(k, "rstcount");   // update bookkeeping and counters aren't settings
}

bool exportSecretKey(const char* k) {
  return !strcmp(k, "dcnpass") || !strcmp(k, "dcnpass2");
}

void exportSettings(bool withSecrets) {
  nvs_handle_t h;
  if (nvs_open("roip", NVS_READONLY, &h) != ESP_OK) { Con.println(F("No saved settings.")); return; }
  Con.print(F("# ROIP settings, firmware v" FW_VERSION_NUM ", MAC ")); Con.println(dcnUuid());
  Con.println(F("# Paste these lines into the USB console to restore them, then //reboot."));
  int count = 0, secret = 0;
  nvs_iterator_t it = nullptr;
  esp_err_t e = nvs_entry_find(NVS_DEFAULT_PART_NAME, "roip", NVS_TYPE_ANY, &it);
  while (e == ESP_OK && it) {
    nvs_entry_info_t info;
    nvs_entry_info(it, &info);
    const char* k = info.key;
    String val, t;
    bool ok = true;
    if (exportSkipKey(k)) ok = false;
    else if (exportSecretKey(k) && !withSecrets) { secret++; ok = false; }
    else switch (info.type) {
      case NVS_TYPE_U8:  { uint8_t v;  nvs_get_u8(h, k, &v);  t = "u8";  val = String(v); break; }
      case NVS_TYPE_I8:  { int8_t v;   nvs_get_i8(h, k, &v);  t = "i8";  val = String(v); break; }
      case NVS_TYPE_U16: { uint16_t v; nvs_get_u16(h, k, &v); t = "u16"; val = String(v); break; }
      case NVS_TYPE_I16: { int16_t v;  nvs_get_i16(h, k, &v); t = "i16"; val = String(v); break; }
      case NVS_TYPE_U32: { uint32_t v; nvs_get_u32(h, k, &v); t = "u32"; val = String((unsigned long)v); break; }
      case NVS_TYPE_I32: { int32_t v;  nvs_get_i32(h, k, &v); t = "i32"; val = String((long)v); break; }
      case NVS_TYPE_STR: {
        size_t len = 0;
        nvs_get_str(h, k, nullptr, &len);
        char* b = (char*)malloc(len + 1);
        if (!b) { ok = false; break; }
        nvs_get_str(h, k, b, &len);
        t = "s"; val = exportEscape(String(b));
        free(b);
        break;
      }
      case NVS_TYPE_BLOB: {
        size_t len = 0;
        nvs_get_blob(h, k, nullptr, &len);
        if (len > 256) { ok = false; break; }
        uint8_t b[256];
        nvs_get_blob(h, k, b, &len);
        t = "b";
        for (size_t i = 0; i < len; i++) { char x[3]; snprintf(x, sizeof(x), "%02x", b[i]); val += x; }
        break;
      }
      default: ok = false;                       // 64-bit values: none in use
    }
    if (ok) { Con.print(F("//import,")); Con.print(k); Con.print('='); Con.print(t); Con.print(':'); Con.println(val); count++; }
    e = nvs_entry_next(&it);
  }
  nvs_release_iterator(it);
  nvs_close(h);
  Con.print(F("# ")); Con.print(count); Con.print(F(" settings"));
  if (secret) Con.print(F("; the link passwords are left out (set them with //setpassword)"));
  Con.println();
}

// key=type:value
void importSetting(const String &spec) {
  int eq = spec.indexOf('='), colon = spec.indexOf(':', eq + 1);
  if (eq <= 0 || colon < 0) { Con.println(F("Usage: //import,key=type:value")); return; }
  String key = spec.substring(0, eq), t = spec.substring(eq + 1, colon), v = spec.substring(colon + 1);
  key.trim(); t.trim(); t.toLowerCase();
  if (key.length() == 0 || key.length() > 15) { Con.println(F("Refused: key names are 1-15 characters.")); return; }
  if (exportSkipKey(key.c_str())) { Con.println(F("Refused: that key isn't a setting.")); return; }
  nvs_handle_t h;
  if (nvs_open("roip", NVS_READWRITE, &h) != ESP_OK) { Con.println(F("Can't open the settings store.")); return; }
  esp_err_t e = ESP_ERR_INVALID_ARG;
  long n = v.toInt();
  unsigned long un = strtoul(v.c_str(), nullptr, 10);
  if (t == "u8") e = nvs_set_u8(h, key.c_str(), (uint8_t)un);
  else if (t == "i8") e = nvs_set_i8(h, key.c_str(), (int8_t)n);
  else if (t == "u16") e = nvs_set_u16(h, key.c_str(), (uint16_t)un);
  else if (t == "i16") e = nvs_set_i16(h, key.c_str(), (int16_t)n);
  else if (t == "u32") e = nvs_set_u32(h, key.c_str(), (uint32_t)un);
  else if (t == "i32") e = nvs_set_i32(h, key.c_str(), (int32_t)n);
  else if (t == "s") e = nvs_set_str(h, key.c_str(), exportUnescape(v).c_str());
  else if (t == "b") {
    uint8_t b[256];
    size_t len = v.length() / 2;
    if (len > sizeof(b) || (v.length() & 1)) { nvs_close(h); Con.println(F("Refused: bad blob.")); return; }
    for (size_t i = 0; i < len; i++) { char x[3] = { v.charAt(i * 2), v.charAt(i * 2 + 1), 0 }; b[i] = (uint8_t)strtol(x, nullptr, 16); }
    e = nvs_set_blob(h, key.c_str(), b, len);
  } else { nvs_close(h); Con.println(F("Refused: type must be u8, i8, u16, i16, u32, i32, s or b.")); return; }
  if (e == ESP_OK) e = nvs_commit(h);
  nvs_close(h);
  if (e != ESP_OK) { Con.print(F("Not saved: ")); Con.println(esp_err_to_name(e)); return; }
  Con.print(F("Saved ")); Con.print(key); Con.println(F(" -- //reboot when all lines are in."));
}


// ---- v105: the FIRMWARE screen -----------------------------------------------
// While an update runs (and for a little while after), the display shows its
// progress instead of the normal page: connecting, downloading with a bar,
// written and checked / rebooting, failed (30 s), then after the restart: on
// trial with the link countdown, confirmed (15 s), or back on the old
// firmware after a rollback (30 s). The mode button still works; the normal
// page comes back by itself afterwards.
String fwDispSig = "";
unsigned long fwDispLastMs = 0;
bool fwDispShowing = false;

// up to 4 lines of what the screen says; false = nothing to show (normal pages)
bool fwDisplayLines(String &title, String &l1, String &l2, String &l3, int &pct) {
  unsigned long now = millis();
  pct = -1;
  String ver = fwuFoundVer.length() && !fwuFoundVer.startsWith("product") ? fwuFoundVer : String("?");
  title = "FIRMWARE UPDATE";
  if (fwuState == FWU_CONNECT || fwuState == FWU_HEADERS) {
    l1 = "Connecting to server"; l2 = fwuHost; l3 = "Running v" FW_VERSION_NUM;
    return true;
  }
  if (fwuState == FWU_BODY) {
    uint32_t total = fwuWantSize ? fwuWantSize : fwuContentLen;
    pct = total ? (int)((uint64_t)fwuGot * 100 / total) : 0;
    l1 = "Downloading v" + ver;
    l2 = String(fwuGot / 1024) + " of " + String(total / 1024) + " KB  " + String(pct) + "%";
    l3 = "Still running v" FW_VERSION_NUM;
    return true;
  }
  if (fwuState == FWU_READY) {
    l1 = "v" + ver + " written and"; l2 = "checked (SHA-256 OK)"; l3 = "Rebooting into it...";
    pct = 100;
    return true;
  }
  if (fwuState == FWU_FAILED && now - fwuFailedAtMs < 30000) {
    l1 = "Update failed:";
    l2 = fwuError.substring(0, 25); l3 = fwuError.length() > 25 ? fwuError.substring(25, 50) : String("Still on v" FW_VERSION_NUM);
    return true;
  }
  if (otaTrial) {
    title = "NEW FIRMWARE v" FW_VERSION_NUM;
    unsigned long up = otaTrialLinkSinceMs ? (now - otaTrialLinkSinceMs) / 1000 : 0;
    l1 = "On trial";
    l2 = otaTrialLinkSinceMs ? "Link up " + String(up) + " of 30 s" : String("Waiting for the link");
    prefs.begin("roip", true);
    String old = prefs.getString("otaold", "?");
    prefs.end();
    l3 = "v" + old + " kept as backup";
    if (otaTrialLinkSinceMs) pct = (int)(up >= 30 ? 100 : up * 100 / 30);
    return true;
  }
  if (otaConfirmedAtMs && now - otaConfirmedAtMs < 15000) {
    title = "FIRMWARE v" FW_VERSION_NUM;
    l1 = "Confirmed and kept"; l2 = "Update complete"; l3 = "";
    return true;
  }
  if (otaBootNoteUntilMs && (long)(otaBootNoteUntilMs - now) > 0) {
    title = "FIRMWARE ROLLED BACK";
    l1 = "Back on v" FW_VERSION_NUM;
    String r = otaLastResult;
    int c = r.indexOf(": ");
    if (c >= 0) r = r.substring(c + 2);
    l2 = r.substring(0, 25); l3 = r.length() > 25 ? r.substring(25, 50) : String("");
    return true;
  }
  return false;
}

// called first in serviceDisplay(): true = the FIRMWARE screen owns the display now
bool fwDisplayService() {
  String title, l1, l2, l3;
  int pct;
  if (!fwDisplayLines(title, l1, l2, l3, pct)) {
    if (fwDispShowing) {                       // give the display back: the normal page redraws
      fwDispShowing = false;
      fwDispSig = "";
      lastDrawn.page = (DisplayPage)DISPLAY_PAGE_COUNT;
    }
    return false;
  }
  fwDispShowing = true;
  String sig = title + "|" + l1 + "|" + l2 + "|" + l3 + "|" + String(pct);
  unsigned long now = millis();
  if (sig == fwDispSig || now - fwDispLastMs < 300) return true;   // at most ~3 redraws a second
  fwDispSig = sig;
  fwDispLastMs = now;
#ifdef DISPLAY_SSD1309
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_6x10_tf);
  u8g2.drawStr(0, 10, title.c_str());
  u8g2.drawHLine(0, 13, 128);
  u8g2.drawStr(0, 25, l1.c_str());
  u8g2.setFont(u8g2_font_5x7_tf);
  u8g2.drawStr(0, 36, l2.c_str());
  if (pct >= 0) {
    u8g2.drawFrame(0, 41, 128, 9);
    u8g2.drawBox(2, 43, (124 * (pct > 100 ? 100 : pct)) / 100, 5);
  }
  u8g2.drawStr(0, 62, l3.c_str());
  oledSend();
#endif
#ifdef DISPLAY_LCD16X2
  lcd.clear();
  lcd.setCursor(0, 0); lcd.print(l1.substring(0, 16));
  lcd.setCursor(0, 1); lcd.print((pct >= 0 && fwuState == FWU_BODY) ? (String("Download ") + pct + "%").substring(0, 16) : l2.substring(0, 16));
#endif
  return true;
}

unsigned long iterSlowestMs = 0;           // slowest timedCall() in the current loop() pass
const __FlashStringHelper* iterSlowestName = nullptr;

void timedCall(void (*fn)(), const __FlashStringHelper* name) {
  unsigned long t0 = millis();
  fn();
  unsigned long dt = millis() - t0;
  if (dt >= iterSlowestMs) {
    iterSlowestMs = dt;
    iterSlowestName = name;
  }
  if (instrumentationEnabled && dt > LOOP_STALL_WARN_MS) {
    Log.print(F("[STALL] "));
    Log.print(name);
    Log.print(F(" took "));
    Log.print(dt);
    Log.println(F("ms"));
  }
}

void loop() {
  static unsigned long lastLoopStartMs = 0;
  unsigned long loopStartMs = millis();
  if (lastLoopStartMs != 0) {
    unsigned long period = loopStartMs - lastLoopStartMs;
    if (period > tsLoopMaxBoot) {
      tsLoopMaxBoot = period;
      tsLoopMaxBootWhat = (const char*)iterSlowestName; // slowest function in that pass
    }
    if (period > tsLoopMaxCur) tsLoopMaxCur = period;
    if (period > FAULT_STALL_MS) {
      faultLogAdd(FAULT_LOOP_STALL, period, (const char*)iterSlowestName);
    }
    if (instrumentationEnabled && period > LOOP_PERIOD_WARN_MS) {
      Log.print(F("[PERIOD] loop() iteration took "));
      Log.print(period);
      Log.println(F("ms (target ~10ms)"));
    }
  }
  lastLoopStartMs = loopStartMs;
  if (loopStartMs - tsMinuteStartMs >= 60000) { // roll the "last minute" window
    tsMinuteStartMs = loopStartMs;
    tsLoopMaxPrev = tsLoopMaxCur;  tsLoopMaxCur = 0;
    tsLateMaxPrev = tsLateMaxCur;  tsLateMaxCur = 0;
  }
  iterSlowestMs = 0;
  iterSlowestName = nullptr;
  serviceFaultWatch();

  timedCall(serviceEthernetRetry, F("serviceEthernetRetry"));
  timedCall(serviceDhcpMaintain, F("serviceDhcpMaintain"));
  timedCall(serviceDnsResolve, F("serviceDnsResolve"));
  timedCall(serviceConsole, F("serviceConsole"));
  timedCall(serviceHeartbeat, F("serviceHeartbeat"));
  timedCall(serviceRadioState, F("serviceRadioState"));
  timedCall(serviceIncomingAudio, F("serviceIncomingAudio"));
  timedCall(serviceJitterPlayout, F("serviceJitterPlayout"));
  timedCall(updateLossRate, F("updateLossRate"));
  timedCall(serviceAdaptiveCodec, F("serviceAdaptiveCodec"));
  timedCall(serviceDcnBus, F("serviceDcnBus"));
  timedCall(serviceSerial2, F("serviceSerial2")); // v87
  timedCall(serviceSerialKeepalive, F("serviceSerialKeepalive")); // v97
  timedCall(serviceFailover, F("serviceFailover")); // v90

  // TEMPORARY DIAGNOSTIC (v57): direct test for stack-overflow/memory-
  // corruption as the source of the audio corruption -- sequencing/
  // timing diagnostics on both boards showed clean, small, self-
  // resolving behavior in v56 testing, yet the person confirmed the
  // audible corruption (random silence/buzzing) still happens. That
  // combination points at something corrupting actual buffer CONTENT
  // rather than packet arrival timing -- a stack overflow triggered by
  // DCN's local 128-byte buffers (see serviceDcnBus()) combined with
  // this loop() task's full call depth is a concrete, testable
  // candidate. uxTaskGetStackHighWaterMark() reports the WORST-EVER
  // (monotonically shrinking) minimum free stack this task has had --
  // logging every time it drops to a new low, with a timestamp, shows
  // directly whether it's getting dangerously close to 0 and whether
  // that correlates with DCN activity.
  UBaseType_t stackNow = uxTaskGetStackHighWaterMark(NULL);
  if (stackNow < lastReportedStackWatermark) {
    lastReportedStackWatermark = stackNow;
    if (instrumentationEnabled) {
      Log.print(F("[DIAG] loop() task stack watermark NEW LOW: "));
      Log.print(stackNow);
      Log.print(F(" bytes free (worst-ever) @"));
      Log.println(millis());
    }
  }

  timedCall(serviceGpioPassthrough, F("serviceGpioPassthrough"));
  timedCall(serviceIncomingGpio, F("serviceIncomingGpio"));
  timedCall(serviceGpioTimeout, F("serviceGpioTimeout"));
  timedCall(serviceStatusLed, F("serviceStatusLed"));
  timedCall(serviceScopeCapture, F("serviceScopeCapture"));
  timedCall(serviceDisplay, F("serviceDisplay"));
  timedCall(serviceModeButton, F("serviceModeButton"));
  timedCall(serviceLinkReport, F("serviceLinkReport"));
  timedCall(serviceBitrateStats, F("serviceBitrateStats"));
  timedCall(serviceNetPing, F("serviceNetPing"));
  timedCall(serviceLinkTest, F("serviceLinkTest"));
  timedCall(serviceLoopTest, F("serviceLoopTest"));
  timedCall(serviceJitterAdapt, F("serviceJitterAdapt"));
  timedCall(serviceOpusPending, F("serviceOpusPending"));
  timedCall(serviceFwUpdate, F("serviceFwUpdate"));   // v103
  timedCall(serviceOtaTrial, F("serviceOtaTrial"));   // v103
}

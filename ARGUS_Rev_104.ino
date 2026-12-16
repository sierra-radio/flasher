// =============================================================================
// MQTT SERVER IS SELECTABLE: SRS (default) OR HIVEMQ  -- see Rev 104 notes
// =============================================================================
//  Event Counter -- ESP32-S3 -- Switch Closure Timer & Logger
//  v2.53 -- WiFi * NTP * EEPROM Log * HTTP POST * MQTT * Web UI * OTA * LCD
//           ADS1115 voltage (ch0 and ch1) * DS18B20 temperature
//           One DC voltage channel * 1 digital input in POST
//           DCN address bits via NVS SETADDR
//           MQTT: SRS server (default) or HiveMQ Cloud, selectable
//           SSD1306 / SSD1309 128x64 OLED -- dual screen (event counter + keyup stats)
//           16x2 I2C LCD mirrors active OLED page
//           DCN -- Sierra Radio Systems Device Control Network protocol
//           ARGUS splash screen on power-up
//           LittleFS sensor data logger (DI1, V0, V1, Temp, timestamp)
//           ESP-NOW wireless DCN bridge (Rev 89)
//           OPMODE: ENDPOINT / BRIDGE (Rev 90)
//
//  Rev 104 - Changes from Rev 100 (101-103 were used by earlier test builds):
//    - MQTT server is selectable and saved in NVS: SRS (default) or HIVEMQ.
//      MQTT            report the selected server and connection state
//      MQTT,SRS        (or MQTT,1) use mqtt.srs-hub.net, then reboot
//      MQTT,HIVEMQ     (or MQTT,2) use HiveMQ Cloud, then reboot
//    - WiFi setup page has an MQTT server drop-down. Leaving the SSID blank
//      keeps the saved WiFi, so the server can be changed on its own.
//    - INIT (factory reset) returns the selection to SRS.
//    - The link alert says which half is down: MQTT DOWN (no broker) or
//      SRVR DOWN (broker up, status not acknowledged).
//    - Selected server shown in CONFIG, MQTT6146, the web page, the settings
//      menu and the boot log.
//    - handleWebRoot() row buffer enlarged: the System table was being cut off.
//    - TO DROP HIVEMQ LATER: delete its row in MQTT_SERVERS[] and its <option>
//      in AP_PAGE_HTML. Units still set to it fall back to SRS.
//
//  Rev 92 - Changes from Rev 89:
//    - OPMODE NVS variable added (OPMODE_ENDPOINT=0, OPMODE_BRIDGE=1).
//      Default is OPMODE_ENDPOINT (normal operation, unchanged from Rev 89).
//    - OPMODE command: report current mode.
//      OPMODE,ENDPOINT: switch to endpoint mode + reboot.
//      OPMODE,BRIDGE:   switch to bridge mode + reboot.
//    - BRIDGECH,n command: set ESP-NOW channel for bridge mode (1-13),
//      saved to NVS. Default channel 1.
//    - In BRIDGE mode setup() skips WiFi, MQTT, NTP, HTTP, OTA, Web init.
//      ESP-NOW is initialised on the stored bridge channel.
//      All three interfaces (USB serial, RS-485 DCN, ESP-NOW) are fully
//      bridged transparently in both directions.
//    - connectToRouter() now calls WiFi.mode(WIFI_STA) unconditionally
//      before checking credentials, so the WiFi radio is always initialised
//      in STA mode even when no credentials are stored.  This allows
//      espNowInit() to succeed in ENDPOINT mode even without a router.
//    - espNowInit() guard changed from g_wifiConnected to
//      (WiFi.getMode() != WIFI_MODE_NULL) so it runs whenever the WiFi
//      radio has been initialised, regardless of connection state.
//    - Bridge mode LCD: line 0 = "Bridge Mode", line 1 = "CH:n  DCN:--"
//      with a 500 ms traffic flash indicator showing RX source (RS4/ENW/USB).
//    - Bridge mode OLED: oledDrawBridgeScreen() shows mode, channel, and
//      per-interface RX/TX counters (RS-485, ESP-NOW, USB).
//    - lcdBridgeUpdate() called from loop() instead of lcdUpdate() in bridge mode.
//    - Traffic indicator globals: g_dcnTrafficSrc (string), g_dcnTrafficMs.
//    - FW_REVISION updated to Rev 90.
//
//  Changes from Rev 88 (inherited via Rev 89 -- unchanged):
//    - ESP-NOW wireless DCN bridge added.  Any DCN frame received on the
//      RS-485 UART is rebroadcast over ESP-NOW; any DCN frame received over
//      ESP-NOW is rebroadcast on the RS-485 UART.  The command processor
//      accepts DCN frames from either interface.  dcnRespond() always sends
//      to RS-485, ESP-NOW broadcast, and USB serial simultaneously.
//    - Loop prevention: EspNowDcnPacket carries an origin-flags byte.
//      Bit 0 (ORIGIN_RS485) set = do not re-relay to RS-485.
//      Bit 1 (ORIGIN_ESPNOW) set = do not re-relay to ESP-NOW.
//      A packet with both bits set has been fully relayed and is dropped.
//    - processLine() fromDcnPort bool replaced with DcnSource enum
//      (DCN_SRC_USB, DCN_SRC_RS485, DCN_SRC_ESPNOW) for correct relay logic.
//    - espNowInit() initialises ESP-NOW after WiFi, registers broadcast peer
//      on the active WiFi channel, registers send/receive callbacks.
//    - espNowLoop() called from loop(): processes pending received packet and
//      re-initialises ESP-NOW if the WiFi channel has changed.
//    - espNowSend() wraps a DCN frame string and broadcasts it.
//    - wifiWatchdog() calls espNowInit() after a WiFi reconnect so the
//      ESP-NOW channel tracks the new AP channel.
//    - ESPNOW command added: reports ESP-NOW status (enabled, channel,
//      packet counters).
//    - HELP text updated to include ESPNOW command.
//    - FW_REVISION updated to Rev 89.
//
//  Changes from Rev 87 (inherited via Rev 88 -- unchanged):
//    - FW_REVISION updated to Rev 88.
//    - oledDrawDcnOnlyScreen() added: shows DI1 state, V1, V2, and temperature
//      in a clean list layout for use when the server link is down.
//    - linkAlertUpdate() now alternates every 2 seconds between the "LINK DOWN"
//      text screen and the new DCN-only data screen, instead of flashing
//      "LINK DOWN" every 500 ms. Adds showLinkDown static toggle variable.
//    - argus_splash() text frame now shows both "ARGUS" (size 4) and
//      FW_REVISION (size 2, centered) on the final splash frame.
//    - splashUpdate() SPL_SM_PAUSE5 case updated to match: shows ARGUS + FW_REVISION.
//    - splSlideIris(), splBlinkClose(), splBlinkOpen() now call statusBlinkPoll()
//      inside their delay loops so the STATUS LED keeps blinking during splash.
//    - splashDelay() helper added: loops with statusBlinkPoll() + delay(10) so
//      STATUS LED stays alive during all splash hold delays.
//    - argus_splash() updated to use splashDelay() instead of bare delay().
//    - mqttDiagDump() (MQTT6146 command) updated: reports MQTT library name
//      (PubSubClient) explicitly for clarity in diagnostic output.
//    - HELP text updated: MQTT6146 line clarified.
//    - Version string updated to v2.53 Rev 88.
//
//  Changes from Rev 82 (inherited from Rev 87 -- unchanged):
//    - mqttBuildTopics() guarded against repeat calls; topics are built once
//      from the fixed MAC address and never rebuilt on MQTT reconnect.
//    - sensorsInit() ADS continuous-mode start now uses explicit register
//      constant ADS1X15_REG_CONFIG_MUX_SINGLE_0 instead of MUX_BY_CHANNEL[]
//      for broader library version compatibility.
//    - runApMode() now times out after AP_MODE_TIMEOUT_MS (5 min) and reboots
//      so the device recovers automatically if it enters AP mode accidentally.
//    - wifiWatchdog() failure path fixed: g_wifiConnected flag now only set
//      false while attempting reconnect, restored correctly on success/failure.
//    - settingsMenu() now calls wifiWatchdog(), ntpSyncIfNeeded(), and
//      datalogWrite() each iteration so WiFi, NTP, and logging continue
//      while the user is in the menu.
//    - handleWebRoot() and handleWebLog() refactored to use chunked
//      server.sendContent() with fixed char buffers, eliminating repeated
//      String heap allocations that fragment memory over long uptimes.
//    - executeCommand() DLOG block extracted to executeDlogCommand() and
//      main commands extracted to executeMainCommand() to reduce function
//      size and peak stack usage.
//    - countersSave() now uses a dirty-flag pattern: counters are marked
//      dirty on change and saved at most once per COUNTER_SAVE_INTERVAL_MS
//      (1 s) to prevent NVS wear bursts during rapid events.
//    - CONFIG command now reports NTP resync interval and last resync time.
//    - MQTT6146 diagnostic command added to HELP text under Diagnostics.
//    - Web UI /dlog route added: streams the LittleFS CSV log file directly
//      as text/csv so data can be retrieved without serial access.
//    - Version string updated to v2.53 Rev 83.
//    - NTP periodic re-sync: ntpSyncIfNeeded() re-syncs every NTP_RESYNC_MS
//      (6 hours) to prevent clock drift in long-running deployments.
//    - datalogWrite() now calls datalogFlushBuffer() before queuing a new row
//      when the buffer is full, preventing silent row drops at short intervals.
//    - wifiWatchdog() now calls mqttInit() if WiFi reconnects and MQTT is not
//      connected, ensuring MQTT recovers automatically after a WiFi dropout.
//    - buildSensorJson() now emits null for voltage_0/voltage_1 when g_adsOk
//      is false, matching the existing null behaviour for temperature.
//    - handleWebRoot() dead NVS read of storedDcnAddr removed.
//    - datalogFlushBuffer() called before restart in REBOOT, INIT commands
//      and onResetAsserted() so buffered rows are not lost on reboot.
//    - wifiInit() AP mode path checks g_oledOk before calling oledInit()
//      to avoid redundant re-init when Wire/LCD/OLED are already up.
//    - Dead #define ADS_ACTIVE_CH removed.
//    - g_apSsid moved from file scope to local variable in runApMode().
//    - Version string updated to v2.53 Rev 82.
// =============================================================================
//
//  Hardware
//    ESP32-S3, 24LC512 EEPROM,
//    I2C LCD 16x2, SDA=8, SCL=9
//    ADS1115 4-channel ADC (I2C 0x48)  -- channels 0 and 1 used
//    DS18B20 temp sensor   -- GPIO 10, physical pin 18
//    SSD1306 or SSD1309 128x64 OLED -- I2C 0x3C (both simultaneously supported)
//
//  Direct GPIO -- Outputs (active-HIGH):
//    LED1    GPIO  7  physical pin  7   -- indicator LED
//    LED2    GPIO 11  physical pin 19   -- indicator LED
//    LED3    GPIO 14  physical pin 22   -- indicator LED
//    LED4    GPIO  1  physical pin 39   -- indicator LED
//    DO1     GPIO  5  physical pin  5   -- relay output (RY1)
//    STATE1  GPIO 21  physical pin 23   -- tracks DI1 input state (LOW=ON)
//    STATUS  GPIO 39  physical pin 32   -- status LED
//    LINK    GPIO 40  physical pin 33   -- link/comms LED
//    RUNNING GPIO 48  physical pin 25   -- running LED (heartbeat)
//
//  Direct GPIO -- Inputs (active-LOW unless noted):
//    DI1        GPIO  2  physical pin 38  active-LOW  event counter trigger
//    TEMP1      GPIO 10  physical pin 18  DS18B20 one-wire data
//    MODE       GPIO 41  physical pin 34  active-LOW  AP mode at boot
//    STARTSTOP  GPIO 12  physical pin 20  active-LOW  start/stop button + event trigger
//    EVENTRESET GPIO 13  physical pin 21  active-LOW  event reset button
//
//  DCN RS-485 (Serial1 / DCN_SERIAL):
//    TX  GPIO 17  physical pin 10
//    RX  GPIO 18  physical pin 11
//    DIR GPIO 42  physical pin 35 (HIGH=transmit, LOW=receive)
//    Protocol: Sierra Radio Systems DCN, 9600 8N1
//
//  AP mode triggered if GPIO 41 (MODE button) is LOW at boot.
//
//  DCN address resolution (priority order):
//    1. SETADDR stored value (if set)
//    2. Default address 91
//
//  Voltage divider on ADS1115 ch0:
//    10k series resistor + 820 ohm to GND -> ratio = (10000+820)/820 = 13.195
//  Voltage divider on ADS1115 ch1:
//    Configured for 0-3V range -- ADS_CAL[1] = 11.0f (verify your divider)
// =============================================================================

#ifndef CONFIG_IDF_TARGET_ESP32S3
  #error "This firmware requires an ESP32-S3. Select ESP32S3 Dev Module in Tools > Board."
#endif

#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <Adafruit_ADS1X15.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>
#include <OneWire.h>
#include <DallasTemperature.h>
#include <WiFi.h>
#include <WebServer.h>
#include <Preferences.h>
#include <ArduinoOTA.h>
#include <HTTPClient.h>
#include <WiFiClientSecure.h>
#include <PubSubClient.h>
#include <LittleFS.h>
#include <time.h>
#include <math.h>
#include <esp_mac.h>
#include <esp_random.h>
#include <esp_wifi.h>
#include <esp_now.h>
#include "esp_log.h"
#include "esp_task_wdt.h"

// ---------------------------------------------------------------------------
//  VERSION NUMBERING  -- single source of truth for all version strings
// ---------------------------------------------------------------------------
#define FW_VERSION   "v3.00"
#define FW_REVISION  "Rev 104"
#define FW_FULL      "ARGUS DL-1 " FW_VERSION " " FW_REVISION

// ---------------------------------------------------------------------------
//  I2C
// ---------------------------------------------------------------------------
#define SDA_PIN             8
#define SCL_PIN             9

// ---------------------------------------------------------------------------
//  DCN RS-485 port  (Serial1 / DCN_SERIAL)
// ---------------------------------------------------------------------------
#define DCN_SERIAL          Serial1
#define DCN_BAUD            9600
#define DCN_TX_PIN          17
#define DCN_RX_PIN          18
#define DCN_DIR_PIN         42

// ---------------------------------------------------------------------------
//  Direct GPIO -- Outputs (active-HIGH)
// ---------------------------------------------------------------------------
#define LED1_PIN             7
#define LED2_PIN            11
#define LED3_PIN            14
#define LED4_PIN             1
#define DO1_PIN              5
#define STATE1_PIN          21
#define STATUS_PIN          39
#define LINK_PIN            40
#define RUNNING_PIN         48

// ---------------------------------------------------------------------------
//  Direct GPIO -- Inputs (active-LOW unless noted)
// ---------------------------------------------------------------------------
#define DI1_PIN              2
#define TEMP1_PIN           10
#define MODE_PIN            41
#define STARTSTOP_PIN       12
#define EVENTRESET_PIN      13

// ---------------------------------------------------------------------------
//  LCD (16x2 I2C)
// ---------------------------------------------------------------------------
#define LCD_I2C_ADDR        0x27
#define LCD_COLS            16
#define LCD_ROWS            2

// ---------------------------------------------------------------------------
//  OLED (SSD1306 or SSD1309, 128x64 I2C -- both simultaneously supported)
// ---------------------------------------------------------------------------
#define OLED_I2C_ADDR       0x3C
#define OLED_RESET          -1
#define OLED_W              128
#define OLED_H               64
#define OLED_DRAW_MS         40UL
#define OLED_PAGE_FLIP_MS   2000UL

#define BANNER_Y      3
#define DIV_Y1       12
#define DIV_Y2       38
#define DIV_X        63
#define Q_TOP_Y      13
#define Q_BOT_Y      39
#define Q_H          25
#define Q_LEFT_X      1
#define Q_LEFT_W     62
#define Q_RIGHT_X    64
#define Q_RIGHT_W    63
#define LED_R         5
#define LED_GAP       5

#define HEART_PERIOD_MS  10000UL
#define HEART_ON_MS       1000UL

// ---------------------------------------------------------------------------
//  Boot status display Y positions
// ---------------------------------------------------------------------------
#define BOOT_WIFI_Y   0
#define BOOT_MQTT_Y  16
#define BOOT_SRVR_Y  32
#define BOOT_READY_Y 48
#define BOOT_TEXT_SZ  2

// ---------------------------------------------------------------------------
//  EEPROM (24LC512)
// ---------------------------------------------------------------------------
#define EEPROM_I2C_ADDR     0x50
#define EEPROM_SIZE         65536UL
#define EEPROM_WRITE_DELAY  6
#define EEPROM_MAGIC_0      0xEC
#define EEPROM_MAGIC_1      0x01
#define HEADER_ADDR         0x0000
#define HEADER_SIZE         8
#define RECORD_SIZE         32
#define RECORD_START_ADDR   8
#define MAX_RECORDS         ((uint16_t)((EEPROM_SIZE - RECORD_START_ADDR) / RECORD_SIZE))

// ---------------------------------------------------------------------------
//  NTP / time
// ---------------------------------------------------------------------------
#define NTP_SERVER1         "pool.ntp.org"
#define NTP_SERVER2         "time.nist.gov"
#define TZ_OFFSET_SEC       (-8 * 3600)
#define TZ_DST_SEC          3600
#define NTP_SYNC_TIMEOUT_MS 10000UL
#define NTP_RESYNC_MS       21600000UL  // re-sync every 6 hours

// ---------------------------------------------------------------------------
//  HTTP POST
// ---------------------------------------------------------------------------
#define HTTP_POST_URL       "https://www.repeaterbook.com/argus/demo_ingest.php"
#define HTTP_DEMO_TOKEN     "abc123"
#define HTTP_TIMEOUT_MS     10000

// ---------------------------------------------------------------------------
//  MQTT -- selectable server (Rev 104)
//  Topic scheme: argus/prod/<UUID>/{status,heartbeat,lwt,cmd/#} on every server
// ---------------------------------------------------------------------------
#define MQTT_TOPIC_ROOT     "argus/prod"
#define MQTT_RECONNECT_MS   5000UL
#define MQTT_KEEPALIVE_S    60

#define MQTT_PREFS_NS       "mqttcfg"
#define MQTT_PREFS_SERVER   "server"
#define MQTT_SRV_SRS        1           // ids are stored in NVS -- never reuse one
#define MQTT_SRV_HIVEMQ     2
#define MQTT_SRV_DEFAULT    MQTT_SRV_SRS

struct MqttServer {
    uint8_t     id;
    const char *name;       // used by the MQTT,<name> command -- upper case
    const char *host;
    uint16_t    port;
    const char *user;
    const char *pass;
};

// The first row is the default server.
static const MqttServer MQTT_SERVERS[] = {
    { MQTT_SRV_SRS,    "SRS",    "mqtt.srs-hub.net", 8883,
      "argus-device",               "ganymede14646" },
    { MQTT_SRV_HIVEMQ, "HIVEMQ", "argus-1465048e.a02.usw2.aws.hivemq.cloud", 8883,
      "argus-prod-device-shared-v1", "zfC$tgxCP^pkDIaqi-4pfYR*)tBQbCe-" },
};
static const uint8_t MQTT_SERVER_COUNT = sizeof(MQTT_SERVERS) / sizeof(MQTT_SERVERS[0]);

// ---------------------------------------------------------------------------
//  OTA
// ---------------------------------------------------------------------------
#define OTA_HOSTNAME        "argus"
#define OTA_PASSWORD        "ota61466146"

// ---------------------------------------------------------------------------
//  WiFi -- Access Point provisioning
// ---------------------------------------------------------------------------
#define AP_PASSWORD             "12345"
#define AP_MODE_TIMEOUT_MS       300000UL  // AP mode auto-reboot after 5 minutes
#define WIFI_CONNECT_TIMEOUT_MS  15000UL
#define WIFI_RECONNECT_MS        30000UL   // re-attempt STA connect if link drops
#define PREFS_NAMESPACE          "wificfg"
#define PREFS_KEY_SSID           "ssid"
#define PREFS_KEY_PASS           "pass"

// ---------------------------------------------------------------------------
//  DCN Address NVS
// ---------------------------------------------------------------------------
#define DCN_ADDR_PREFS_NS   "dcncfg"
#define DCN_ADDR_PREFS_KEY  "addr"
#define DCN_ADDR_UNSET      0xFF
#define DCN_DEFAULT_ADDR    91

// ---------------------------------------------------------------------------
//  LINK ALERT DEFINES NVS
// ---------------------------------------------------------------------------
#define LINKALERT_PREFS_NS   "linkcfg"
#define LINKALERT_PREFS_KEY  "alert"

// ---------------------------------------------------------------------------
//  Counter persistence (NVS / Preferences)
// ---------------------------------------------------------------------------
#define CTR_PREFS_NS        "evtcfg"
#define CTR_PREFS_COUNT     "count"
#define CTR_PREFS_TOTAL_SEC "totalsec"

// ---------------------------------------------------------------------------
//  Relay state persistence (NVS / Preferences)
// ---------------------------------------------------------------------------
#define RELAY_PREFS_NS      "relaycfg"
#define RELAY_PREFS_KEY     "ry1"

// ---------------------------------------------------------------------------
//  Periodic splash interval (NVS / Preferences)
// ---------------------------------------------------------------------------
#define SPLASH_PREFS_NS     "splashcfg"
#define SPLASH_PREFS_KEY    "interval"

// ---------------------------------------------------------------------------
//  Status sequence counter (NVS / Preferences)
// ---------------------------------------------------------------------------
#define SEQ_PREFS_NS        "seqcfg"
#define SEQ_PREFS_KEY       "statusseq"
#define SEQ_NVS_SAVE_EVERY  10          // save g_statusSeq every N increments

// ---------------------------------------------------------------------------
//  Data logger (NVS / Preferences + LittleFS)
// ---------------------------------------------------------------------------
#define DLOG_PREFS_NS       "dlogcfg"
#define DLOG_PREFS_EN       "en"
#define DLOG_PREFS_INTERVAL "interval"
#define DLOG_FILE           "/datalog.csv"
#define DLOG_MAX_BYTES      1000000UL   // 1 MB hard cap
#define DLOG_DEFAULT_SEC    60UL        // default interval: 60 seconds
#define DLOG_BUFFER_ROWS    4           // rows to buffer before flushing to flash

// ---------------------------------------------------------------------------
//  Server round-trip ACK timeout
// ---------------------------------------------------------------------------
#define SRVR_ACK_TIMEOUT_MS      10000UL
#define SRVR_ACK_BOOT_TIMEOUT_MS  5000UL
#define SRVR_ACK_MISS_MAX         3       // consecutive misses before link-down

// ---------------------------------------------------------------------------
//  Timing
// ---------------------------------------------------------------------------
#define POLL_INTERVAL_MS      5UL
#define DEBOUNCE_COUNTS       3
#define STATUS_INTERVAL_MS    60000UL
#define COUNTER_SAVE_INTERVAL_MS 1000UL // dirty-flag NVS save rate limit
#define MIN_PULSE_US          1000UL
#define SENSOR_POLL_MS        1000UL
#define VOLTAGE_POLL_MS       1000UL
#define TEMP_POLL_MS          2000UL
#define TEMP_CONV_MS           800UL
#define LED_SCAN_MS             60UL

// ---------------------------------------------------------------------------
//  ROLLCALL random delay bounds (milliseconds)
// ---------------------------------------------------------------------------
#define ROLLCALL_MIN_MS     5000UL
#define ROLLCALL_MAX_MS    15000UL

// ---------------------------------------------------------------------------
//  ADS1115  -- channels 0 and 1, continuous conversion mode
// ---------------------------------------------------------------------------
#define ADS_I2C_ADDR        0x48
#define ADS_GAIN            GAIN_ONE
static uint8_t g_adsActiveCh = 0;      // which channel is currently converting

// ---------------------------------------------------------------------------
//  DS18B20
// ---------------------------------------------------------------------------
#define DS18B20_PIN_A       TEMP1_PIN

// ---------------------------------------------------------------------------
//  OPMODE -- Rev 90
// ---------------------------------------------------------------------------
#define OPMODE_PREFS_NS      "opmodecfg"
#define OPMODE_PREFS_KEY     "mode"
#define OPMODE_PREFS_BRGCH   "brgch"
#define OPMODE_ENDPOINT      0
#define OPMODE_BRIDGE        1
#define BRIDGE_CH_DEFAULT    1
#define BRIDGE_TRAFFIC_MS    500UL   // traffic indicator display duration

// ---------------------------------------------------------------------------
//  Globals -- hardware objects
// ---------------------------------------------------------------------------
LiquidCrystal_I2C  lcd(LCD_I2C_ADDR, LCD_COLS, LCD_ROWS);
Adafruit_SSD1306   oled(OLED_W, OLED_H, &Wire, OLED_RESET);
Preferences        prefs;
WebServer          server(80);

// MQTT
WiFiClientSecure   g_mqttTlsClient;
PubSubClient       g_mqtt(g_mqttTlsClient);
const MqttServer  *g_mqttServer          = &MQTT_SERVERS[0];   // selected server
char               g_deviceId[13]        = "";
char               g_topicStatus[64]     = "";
char               g_topicHeartbeat[64]  = "";
char               g_topicLwt[64]        = "";
char               g_topicStatusAck[72]  = "";   // argus/prod/<UUID>/status/ack
char               g_topicCmdWild[72]    = "";   // argus/prod/<UUID>/cmd/#
char               g_topicCmdBase[68]    = "";   // argus/prod/<UUID>/cmd  (prefix for matching)
bool               g_mqttConnected       = false;
bool               g_mqttTopicsBuilt     = false;  // guard: build topics only once
unsigned long      g_lastMqttRetryMs     = 0;
char               g_lastMqttTime[24]    = "never";
bool               g_lastMqttOk          = false;

// MQTT round-trip health
uint32_t           g_statusSeq          = 0;
char               g_pendingPingId[36]  = "";
uint64_t           g_pendingPingSentUs  = 0;
bool               g_pendingPingActive  = false;
char               g_lastAckPingId[36]  = "";
uint32_t           g_lastAckRttMs       = 0;
unsigned long      g_lastAckReceivedMs  = 0;
bool               g_relayListenerReady = false;
bool               g_srvrPathOk         = false;
unsigned long      g_srvrAckCheckMs     = 0;
uint8_t            g_srvrAckMissCount   = 0;     // consecutive ACK misses

// Link Alert
bool  g_linkAlertEnabled  = true;
bool  g_linkAlertActive   = false;

// ADS1115
Adafruit_ADS1115   ads;
bool               g_adsOk      = false;
float              g_voltage[4] = {0.0f, 0.0f, 0.0f, 0.0f};
const float        ADS_CAL[4]   = { 13.195f, 11.0f, 11.0f, 11.0f };

// DS18B20
OneWire            owA(DS18B20_PIN_A);
DallasTemperature  dsA(&owA);
bool               g_dsAOk          = false;
float              g_tempA          = -999.0f;
bool               g_tempPending    = false;
unsigned long      g_tempRequestedAt = 0;

// Event state
uint32_t           g_eventCount        = 0;
uint32_t           g_totalSec          = 0;
uint64_t           g_switchClosedAt    = 0;
bool               g_switchClosed      = false;
bool               g_resetActive       = false;
uint8_t            g_eventDbCount      = 0;
uint8_t            g_resetDbCount      = 0;
char               g_lastEventTime[24] = "none";
uint32_t           g_lastDurationSec   = 0;

// System state
bool               g_wifiConnected     = false;
bool               g_ntpSynced         = false;
unsigned long      g_ntpLastSyncMs     = 0;       // millis() of last successful sync
bool               g_eepromOk          = false;
uint16_t           g_eepromWritePtr    = 0;
uint16_t           g_eepromRecordCount = 0;
bool               g_lastPostOk        = false;
char               g_lastPostTime[24]  = "never";

// WiFi reconnect watchdog
unsigned long      g_wifiLostMs        = 0;
bool               g_wifiWasLost       = false;

// OLED state
bool               g_oledOk        = false;
bool               g_oledSsd1306Ok = false;
bool               g_oledSsd1309Ok = false;
uint8_t            g_oledPage      = 0;
unsigned long      g_lastOledFlip  = 0;
bool               g_heartVisible  = false;
unsigned long      g_heartLastBeat = 0;

// DCN state
uint8_t            g_dcnAddr     = DCN_DEFAULT_ADDR;
uint8_t            g_dcnLastFrom = 0;
bool               g_quietMode   = true;

// UUID
char               g_uuid[13]    = "000000000000";

// ---------------------------------------------------------------------------
//  OPMODE -- Rev 90
// ---------------------------------------------------------------------------
uint8_t            g_opMode         = OPMODE_ENDPOINT;
uint8_t            g_bridgeChannel  = BRIDGE_CH_DEFAULT;

// Bridge mode traffic indicator
char               g_dcnTrafficSrc[4]  = "--";   // "RS4", "ENW", "USB", "--"
unsigned long      g_dcnTrafficMs      = 0;

// Bridge mode per-interface counters
uint32_t           g_bridgeRxRs485    = 0;
uint32_t           g_bridgeRxEspNow   = 0;
uint32_t           g_bridgeRxUsb      = 0;
uint32_t           g_bridgeTxRs485    = 0;
uint32_t           g_bridgeTxEspNow   = 0;
uint32_t           g_bridgeTxUsb      = 0;

// ---------------------------------------------------------------------------
//  Data logger state
// ---------------------------------------------------------------------------
bool               g_datalogEnabled     = false;
uint32_t           g_datalogIntervalSec = DLOG_DEFAULT_SEC;
unsigned long      g_datalogLastMs      = 0;
bool               g_littleFsOk         = false;
uint32_t           g_datalogBytes       = 0;

// Data logger row buffer
static char        g_dlogBuf[DLOG_BUFFER_ROWS][80];
static uint8_t     g_dlogBufCount = 0;
static bool        g_dlogNeedHeader = false;

// ---------------------------------------------------------------------------
//  Boot STATUS LED blink state
// ---------------------------------------------------------------------------
bool               g_bootStatusSolid  = false;
unsigned long      g_statusBlinkMs    = 0;
bool               g_statusBlinkState = false;

// Counter dirty-flag -- save to NVS at most once per COUNTER_SAVE_INTERVAL_MS
bool               g_countersDirty    = false;
unsigned long      g_countersDirtyMs  = 0;

// ===========================================================================
//  ESP-NOW DCN bridge  (Rev 89)
// ===========================================================================

#define ESPNOW_ORIGIN_RS485   0x01
#define ESPNOW_ORIGIN_ESPNOW  0x02
#define ESPNOW_DCN_FRAME_MAX  128

typedef struct {
    uint8_t  originFlags;
    char     frame[ESPNOW_DCN_FRAME_MAX];
} EspNowDcnPacket;

static const uint8_t ESPNOW_BROADCAST[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };

bool               g_espNowOk          = false;
uint8_t            g_espNowChannel     = 0;
uint32_t           g_espNowTxCount     = 0;
uint32_t           g_espNowRxCount     = 0;
uint32_t           g_espNowDropCount   = 0;

static volatile bool      g_espNowPktPending  = false;
static EspNowDcnPacket    g_espNowPktBuf;

// ===========================================================================
//  Non-blocking splash screen state machine
// ===========================================================================
enum SplashSM {
    SPL_SM_IDLE = 0,
    SPL_SM_EYE_OPEN,
    SPL_SM_BLINK1_CLOSE,
    SPL_SM_BLINK1_HOLD,
    SPL_SM_BLINK1_OPEN,
    SPL_SM_PAUSE1,
    SPL_SM_SLIDE_L,
    SPL_SM_PAUSE2,
    SPL_SM_SLIDE_LR,
    SPL_SM_PAUSE3,
    SPL_SM_SLIDE_RC,
    SPL_SM_PAUSE4,
    SPL_SM_BLINK2_CLOSE,
    SPL_SM_BLINK2_HOLD,
    SPL_SM_BLINK2_OPEN,
    SPL_SM_PAUSE5,
    SPL_SM_TEXT,
    SPL_SM_DONE
};

SplashSM       g_splashSM        = SPL_SM_IDLE;
unsigned long  g_splashPhaseMs   = 0;
uint8_t        g_splashStep      = 0;
float          g_splashIrisX     = 0.0f;

unsigned long  g_splashIntervalMs = 0;
unsigned long  g_splashLastAuto   = 0;

// ===========================================================================
//  DCN source enum
// ===========================================================================
enum DcnSource {
    DCN_SRC_USB    = 0,
    DCN_SRC_RS485  = 1,
    DCN_SRC_ESPNOW = 2
};

// ===========================================================================
//  Forward declarations
// ===========================================================================
void onSwitchClosed();
void onSwitchOpened();
void onResetAsserted();
void printStatus();
void formatDuration(uint32_t sec, char *buf, uint8_t bufLen);
void executeCommand(const char *cmd);
void processLine(char *buf, uint8_t len, DcnSource src);
void checkSerialCommand();
void dcnRespond(const char *resp);
bool parseDcnPacket(const char *pkt, uint8_t len, char *payloadOut, uint8_t payloadMaxLen);
uint8_t readDcnAddress();
void sensorsInit();
void readVoltages();
void tempRequestConversion();
void tempCollectResult();
void buildUuidFromMac();
void wifiInit();
void runApMode();
void connectToRouter();
void ntpInit();
static void ntpSyncIfNeeded();
bool getTimeString(char *buf, uint8_t bufLen);
time_t getEpoch();
void eepromInit();
void eepromClear();
void eepromWriteEvent(uint32_t epoch, uint32_t eventNum,
                      uint32_t durationSec, uint32_t totalSec);
bool eepromReadRecord(uint16_t index, uint32_t &epoch, uint32_t &eventNum,
                      uint32_t &durationSec, uint32_t &totalSec);
void httpPostClosed(const char *timeStr);
void httpPostEvent(uint32_t durationSec, uint32_t totalSec, const char *timeStr);
void httpPostStatus();
void httpPostReset();
void mqttBuildTopics();
void mqttInit();
void mqttLoop();
void mqttPublish(const char *topic, const char *payload, bool retain = false);
void mqttCallback(char *topic, byte *payload, unsigned int length);
void mqttPublishStatus();
void mqttPublishHeartbeat();
void webInit();
void handleWebRoot();
void handleWebLog();
void handleWebReset();
void handleWebDlog();
static void executeDlogCommand(const char *cmd);
static void executeMainCommand(const char *cmd);
void otaInit();
void lcdInit();
void lcdPrint(const char *line0, const char *line1);
void lcdUpdate();
void lcdBridgeUpdate();
void updateStatusLeds();
void oledInit();
void oledDrawBootScreen();
void oledBootStatus(uint8_t lineY, const char *text);
void oledUpdate();
void splashTrigger();
void splashUpdate();
void oledDrawScreen1();
void oledDrawScreen2();
void oledDrawDcnOnlyScreen();
void oledDrawBridgeScreen();
void oledDrawLED(int cx, int cy, int r, bool on);
void oledDrawLabelLED(const char* label, int qx, int qw, int qy, int qh, bool on);
void oledDrawHeart(int cx, int cy);
void oledUpdateHeart(unsigned long now);
void oledDrawPageDots(uint8_t page);
void oledPrintCentred(const char* s, int x, int y, int w, int sz = 1);
int  oledStrPixelWidth(const char* s, int sz);
void argus_splash();
void settingsMenu();
static void dcnSendUpdate();

void datalogInit();
void datalogWrite();
void datalogFlushBuffer();
void datalogClear();
void datalogDump(bool toUsb, bool toDcn);
static void datalogSavePrefs();

static void statusBlinkPoll();
static void countersSavePoll();
static void relaySet(uint8_t state);
static void relayRestore();
static void linkAlertUpdate();
static void wifiWatchdog();

void espNowInit();
static void espNowLoop();
static void espNowSend(const char *dcnFrame, uint8_t originFlags);

// OPMODE helpers -- Rev 90
static void opmodeLoad();
static void opmodeSave(uint8_t mode);
static void bridgeChSave(uint8_t ch);

// MQTT server selection -- Rev 104
static void mqttServerLoad();
static void mqttServerSave(uint8_t id);
static const MqttServer *mqttServerFind(uint8_t id);
static void executeMqttCommand(const char *cmd);
void bridgeModeSetup();
void bridgeModeLoop();

// ===========================================================================
//  dprint / dprintln -- suppressed in quiet mode
// ===========================================================================
template<typename T> void dprint(T val)           { if (!g_quietMode) Serial.print(val); }
template<typename T> void dprint(T val, int fmt)   { if (!g_quietMode) Serial.print(val, fmt); }
template<typename T> void dprintln(T val)          { if (!g_quietMode) Serial.println(val); }
template<typename T> void dprintln(T val, int fmt) { if (!g_quietMode) Serial.println(val, fmt); }
void dprintln()                                    { if (!g_quietMode) Serial.println(); }

// ===========================================================================
//  UUID helper
// ===========================================================================
void buildUuidFromMac()
{
    uint8_t mac[6];
    esp_read_mac(mac, ESP_MAC_WIFI_STA);
    snprintf(g_uuid, sizeof(g_uuid),
             "%02X%02X%02X%02X%02X%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    Serial.print(F("[UUID] ")); Serial.println(g_uuid);
}

// ===========================================================================
//  OPMODE helpers -- Rev 90
// ===========================================================================
static void opmodeLoad()
{
    prefs.begin(OPMODE_PREFS_NS, true);
    g_opMode        = prefs.getUChar(OPMODE_PREFS_KEY,   OPMODE_ENDPOINT);
    g_bridgeChannel = prefs.getUChar(OPMODE_PREFS_BRGCH, BRIDGE_CH_DEFAULT);
    prefs.end();
    if (g_bridgeChannel < 1 || g_bridgeChannel > 13) g_bridgeChannel = BRIDGE_CH_DEFAULT;
    Serial.print(F("[OPMODE] Mode: "));
    Serial.println(g_opMode == OPMODE_BRIDGE ? F("BRIDGE") : F("ENDPOINT"));
    Serial.print(F("[OPMODE] Bridge channel: ")); Serial.println(g_bridgeChannel);
}

static void opmodeSave(uint8_t mode)
{
    prefs.begin(OPMODE_PREFS_NS, false);
    prefs.putUChar(OPMODE_PREFS_KEY, mode);
    prefs.end();
    g_opMode = mode;
}

static void bridgeChSave(uint8_t ch)
{
    if (ch < 1 || ch > 13) ch = BRIDGE_CH_DEFAULT;
    prefs.begin(OPMODE_PREFS_NS, false);
    prefs.putUChar(OPMODE_PREFS_BRGCH, ch);
    prefs.end();
    g_bridgeChannel = ch;
}

// ===========================================================================
//  MQTT server selection -- Rev 104
// ===========================================================================
static const MqttServer *mqttServerFind(uint8_t id)
{
    for (uint8_t i = 0; i < MQTT_SERVER_COUNT; i++)
        if (MQTT_SERVERS[i].id == id) return &MQTT_SERVERS[i];
    return nullptr;
}

static void mqttServerLoad()
{
    prefs.begin(MQTT_PREFS_NS, true);
    uint8_t id = prefs.getUChar(MQTT_PREFS_SERVER, MQTT_SRV_DEFAULT);
    prefs.end();
    g_mqttServer = mqttServerFind(id);
    if (!g_mqttServer) g_mqttServer = &MQTT_SERVERS[0];   // saved server no longer offered
    Serial.print(F("[MQTT] Server: ")); Serial.print(g_mqttServer->name);
    Serial.print(F(" ("));              Serial.print(g_mqttServer->host); Serial.println(F(")"));
}

// Saved only; takes effect at the next boot.
static void mqttServerSave(uint8_t id)
{
    prefs.begin(MQTT_PREFS_NS, false);
    prefs.putUChar(MQTT_PREFS_SERVER, id);
    prefs.end();
}

// ===========================================================================
//  Relay helpers
// ===========================================================================
static void relaySet(uint8_t state)
{
    uint8_t s = state ? 1 : 0;
    digitalWrite(DO1_PIN, s ? HIGH : LOW);
    prefs.begin(RELAY_PREFS_NS, false);
    prefs.putUChar(RELAY_PREFS_KEY, s);
    prefs.end();
    g_mqtt.loop();
    g_srvrAckCheckMs = millis();
    Serial.print(F("[RY1] Relay "));
    Serial.print(s ? F("ON") : F("OFF"));
    Serial.println(F(" -- state saved to NVS"));
}

static void relayRestore()
{
    prefs.begin(RELAY_PREFS_NS, true);
    uint8_t saved = prefs.getUChar(RELAY_PREFS_KEY, 0);
    prefs.end();
    digitalWrite(DO1_PIN, saved ? HIGH : LOW);
    Serial.print(F("[RY1] Restored saved relay state: "));
    Serial.println(saved ? F("ON") : F("OFF"));
}

// ===========================================================================
//  WiFi watchdog
// ===========================================================================
static void wifiWatchdog()
{
    if (!g_wifiConnected) return;
    if (WiFi.status() == WL_CONNECTED) {
        g_wifiWasLost = false;
        return;
    }
    if (!g_wifiWasLost) {
        g_wifiWasLost = true;
        g_wifiLostMs  = millis();
        Serial.println(F("[WiFi] Link lost -- will retry in 30 s"));
        return;
    }
    if ((millis() - g_wifiLostMs) >= WIFI_RECONNECT_MS) {
        Serial.println(F("[WiFi] Reconnecting..."));
        g_wifiWasLost = false;
        connectToRouter();
        if (g_wifiConnected) {
            Serial.println(F("[WiFi] Reconnected"));
            if (!g_mqttConnected) {
                Serial.println(F("[WiFi] Re-initialising MQTT after reconnect..."));
                mqttInit();
            }
            espNowInit();
        } else {
            g_wifiWasLost = true;
            g_wifiLostMs  = millis();
            Serial.println(F("[WiFi] Reconnect failed -- will retry"));
        }
    }
}

// ===========================================================================
//  wifiRadioResetForAP
// ===========================================================================
static void wifiRadioResetForAP(char *apSsidOut, uint8_t apSsidLen)
{
    Serial.println(F("[AP] Starting..."));
    WiFi.persistent(false);
    WiFi.disconnect(true);
    delay(100);
    WiFi.softAP("ARGUS", "12345", 1, 0, 4);
    WiFi.mode(WIFI_AP);
    delay(500);
    strncpy(apSsidOut, WiFi.softAPSSID().c_str(), apSsidLen - 1);
    apSsidOut[apSsidLen - 1] = '\0';
    Serial.print(F("[AP] softAP returned: "));
    Serial.println(WiFi.softAPSSID());
    Serial.print(F("[AP] IP  : ")); Serial.println(WiFi.softAPIP());
}

// ===========================================================================
//  OLED begin helper
// ===========================================================================
static int oledBegin()
{
    g_oledSsd1309Ok = oled.begin(SSD1306_EXTERNALVCC, OLED_I2C_ADDR);
    Serial.println(g_oledSsd1309Ok ? F("OK (EXTERNALVCC -- SSD1309)") : F("EXTERNALVCC failed"));
    g_oledSsd1306Ok = oled.begin(SSD1306_SWITCHCAPVCC, OLED_I2C_ADDR);
    Serial.println(g_oledSsd1306Ok ? F("OK (SWITCHCAPVCC -- SSD1306)") : F("SWITCHCAPVCC failed"));
    if (g_oledSsd1306Ok || g_oledSsd1309Ok) return SSD1306_SWITCHCAPVCC;
    Serial.println(F("NOT FOUND -- OLED disabled"));
    return -1;
}

// ===========================================================================
//  DCN UPDATE response
// ===========================================================================
static void dcnSendUpdate()
{
    uint8_t relayState = digitalRead(DO1_PIN);
    uint8_t di1State   = (digitalRead(DI1_PIN) == LOW) ? 1 : 0;
    char tempBuf[8];
    if (g_dsAOk && g_tempA > -999.0f)
        snprintf(tempBuf, sizeof(tempBuf), "%d", (int)round(g_tempA));
    else
        strncpy(tempBuf, "-", sizeof(tempBuf));
    char resp[128];
    snprintf(resp, sizeof(resp),
             "/%02d%02d:UPDATE,DL1,%u,%u,%.1f,%.1f,%s,%lu,%lu:XX",
             g_dcnAddr, g_dcnLastFrom,
             relayState, di1State,
             g_voltage[0], g_voltage[1],
             tempBuf,
             (unsigned long)g_eventCount,
             (unsigned long)g_totalSec);
    dcnRespond(resp);
}

// ===========================================================================
//  DATA LOGGER
// ===========================================================================

static void datalogSavePrefs()
{
    prefs.begin(DLOG_PREFS_NS, false);
    prefs.putBool(DLOG_PREFS_EN,        g_datalogEnabled);
    prefs.putULong(DLOG_PREFS_INTERVAL, (unsigned long)g_datalogIntervalSec);
    prefs.end();
}

void datalogInit()
{
    if (!LittleFS.begin(true)) {
        Serial.println(F("[DLOG] LittleFS mount FAILED -- data logging unavailable"));
        g_littleFsOk = false;
        return;
    }
    g_littleFsOk = true;
    Serial.println(F("[DLOG] LittleFS mounted OK"));

    prefs.begin(DLOG_PREFS_NS, true);
    g_datalogEnabled     = prefs.getBool(DLOG_PREFS_EN, false);
    g_datalogIntervalSec = (uint32_t)prefs.getULong(DLOG_PREFS_INTERVAL,
                                                     (unsigned long)DLOG_DEFAULT_SEC);
    prefs.end();
    if (g_datalogIntervalSec < 1) g_datalogIntervalSec = 1;

    if (LittleFS.exists(DLOG_FILE)) {
        File f = LittleFS.open(DLOG_FILE, "r");
        if (f) { g_datalogBytes = (uint32_t)f.size(); f.close(); }
    } else {
        g_datalogBytes   = 0;
        g_dlogNeedHeader = true;
    }

    g_dlogBufCount   = 0;
    g_dlogNeedHeader = !LittleFS.exists(DLOG_FILE);

    Serial.print(F("[DLOG] Enabled: "));   Serial.println(g_datalogEnabled ? F("YES") : F("NO"));
    Serial.print(F("[DLOG] Interval: "));  Serial.print(g_datalogIntervalSec); Serial.println(F(" s"));
    Serial.print(F("[DLOG] File size: ")); Serial.print(g_datalogBytes);       Serial.println(F(" bytes"));

    g_datalogLastMs = millis();
}

void datalogFlushBuffer()
{
    if (!g_littleFsOk || g_dlogBufCount == 0) return;
    if (g_datalogBytes >= DLOG_MAX_BYTES) return;

    File f = LittleFS.open(DLOG_FILE, g_dlogNeedHeader ? "w" : "a");
    if (!f) {
        Serial.println(F("[DLOG] ERROR -- could not open file for flush"));
        return;
    }

    if (g_dlogNeedHeader) {
        const char *hdr = "timestamp,di1,voltage_0,voltage_1,tempF\n";
        f.print(hdr);
        g_datalogBytes  += (uint32_t)strlen(hdr);
        g_dlogNeedHeader = false;
    }

    for (uint8_t i = 0; i < g_dlogBufCount; i++) {
        f.print(g_dlogBuf[i]);
        g_datalogBytes += (uint32_t)strlen(g_dlogBuf[i]);
    }
    f.close();

    dprint(F("[DLOG] Flushed ")); dprint(g_dlogBufCount);
    dprint(F(" row(s) (")); dprint(g_datalogBytes); dprintln(F(" bytes total)"));

    g_dlogBufCount = 0;
}

void datalogWrite()
{
    if (!g_datalogEnabled) return;
    if (!g_littleFsOk)     return;
    if (g_datalogBytes >= DLOG_MAX_BYTES) {
        static bool capWarned = false;
        if (!capWarned) {
            Serial.println(F("[DLOG] 1 MB cap reached -- logging paused. Use DLOG,CLEAR to reset."));
            capWarned = true;
        }
        return;
    }

    char timeStr[24];
    if (!getTimeString(timeStr, sizeof(timeStr)))
        strncpy(timeStr, "0000-00-00 00:00:00", sizeof(timeStr));

    uint8_t di1  = (digitalRead(DI1_PIN) == LOW) ? 1 : 0;
    float   v0   = g_voltage[0];
    float   v1   = g_voltage[1];
    float   temp = g_tempA;

    if (g_dlogBufCount >= DLOG_BUFFER_ROWS)
        datalogFlushBuffer();

    if (g_dlogBufCount < DLOG_BUFFER_ROWS) {
        if (temp > -999.0f)
            snprintf(g_dlogBuf[g_dlogBufCount], sizeof(g_dlogBuf[0]),
                     "%s,%u,%.3f,%.3f,%.2f\n", timeStr, di1, v0, v1, temp);
        else
            snprintf(g_dlogBuf[g_dlogBufCount], sizeof(g_dlogBuf[0]),
                     "%s,%u,%.3f,%.3f,\n", timeStr, di1, v0, v1);
        g_dlogBufCount++;
    }

    if (g_dlogBufCount >= DLOG_BUFFER_ROWS)
        datalogFlushBuffer();
}

void datalogClear()
{
    datalogFlushBuffer();
    g_dlogBufCount   = 0;
    g_dlogNeedHeader = true;
    if (!g_littleFsOk) {
        Serial.println(F("[DLOG] LittleFS not available -- cannot clear"));
        return;
    }
    if (LittleFS.exists(DLOG_FILE)) {
        LittleFS.remove(DLOG_FILE);
        Serial.println(F("[DLOG] Log file deleted"));
    } else {
        Serial.println(F("[DLOG] Log file did not exist -- nothing to clear"));
    }
    g_datalogBytes = 0;
}

void datalogDump(bool toUsb, bool toDcn)
{
    datalogFlushBuffer();
    if (!g_littleFsOk) {
        if (toUsb) Serial.println(F("[DLOG] LittleFS not available"));
        return;
    }
    if (!LittleFS.exists(DLOG_FILE)) {
        if (toUsb) Serial.println(F("[DLOG] No log file found -- log is empty"));
        return;
    }

    File f = LittleFS.open(DLOG_FILE, "r");
    if (!f) {
        if (toUsb) Serial.println(F("[DLOG] ERROR -- could not open log file"));
        return;
    }

    uint32_t fileSize = (uint32_t)f.size();

    if (toUsb) {
        Serial.println(F(""));
        Serial.println(F("===== DLOG DUMP START ====="));
        Serial.print(F("# File: ")); Serial.println(DLOG_FILE);
        Serial.print(F("# Size: ")); Serial.print(fileSize); Serial.println(F(" bytes"));
        Serial.print(F("# Logging: ")); Serial.println(g_datalogEnabled ? F("ON") : F("OFF"));
        Serial.print(F("# Interval: ")); Serial.print(g_datalogIntervalSec); Serial.println(F(" s"));
        Serial.println(F(""));
    }

    char lineBuf[96];
    uint8_t pos = 0;

    while (f.available()) {
        char c = (char)f.read();
        if (c == '\n' || c == '\r') {
            if (pos > 0) {
                lineBuf[pos] = '\0';
                if (toUsb) Serial.println(lineBuf);
                if (toDcn) {
                    digitalWrite(DCN_DIR_PIN, HIGH);
                    DCN_SERIAL.println(lineBuf);
                    DCN_SERIAL.flush();
                    digitalWrite(DCN_DIR_PIN, LOW);
                    delay(5);
                }
                pos = 0;
            }
        } else {
            if (pos < sizeof(lineBuf) - 1) lineBuf[pos++] = c;
        }
        ArduinoOTA.handle();
        g_mqtt.loop();
    }

    f.close();

    if (toUsb) {
        Serial.println(F(""));
        Serial.println(F("===== DLOG DUMP END ====="));
        Serial.println(F(""));
    }
}

// ===========================================================================
//  ARGUS SPLASH SCREEN
// ===========================================================================
#define SPL_EYE_CX   64
#define SPL_EYE_CY   32
#define SPL_EYE_RX   38
#define SPL_EYE_RY   20
#define SPL_IRIS_R   13
#define SPL_PUPIL_R   9
#define SPL_GLINT_R   2
#define SPL_TRAVEL   14
#define SPL_BLINK_STEPS    6
#define SPL_BLINK_CLOSE_MS 90
#define SPL_BLINK_HOLD_MS  70
#define SPL_BLINK_OPEN_MS  120

static float splEase(float t) {
    return t < 0.5f ? 4*t*t*t : 1.0f - powf(-2*t+2, 3) / 2.0f;
}

static void splDrawEye(float squint, float iox) {
    oled.clearDisplay();
    const float rx = SPL_EYE_RX, ry = SPL_EYE_RY;
    float lidGap = ry * (1.0f - squint);
    int   lidTop = SPL_EYE_CY - (int)lidGap;
    int   lidBot = SPL_EYE_CY + (int)lidGap;
    for (int dy = -(int)ry; dy <= (int)ry; dy++) {
        int py = SPL_EYE_CY + dy;
        if (py < lidTop || py > lidBot) continue;
        float norm = (float)dy / ry;
        float half = rx * sqrtf(1.0f - norm * norm);
        oled.drawLine(SPL_EYE_CX - (int)half, py,
                      SPL_EYE_CX + (int)half, py, WHITE);
    }
    if (squint < 0.90f) {
        int ix = SPL_EYE_CX + (int)iox;
        int iy = SPL_EYE_CY;
        int cr = min(SPL_IRIS_R, (int)lidGap);
        if (cr > 1) {
            oled.fillCircle(ix, iy, cr, BLACK);
            oled.drawCircle(ix, iy, cr, WHITE);
            if (cr > 4) oled.drawCircle(ix, iy, cr - 3, WHITE);
            int pr = min(SPL_PUPIL_R, cr - 1);
            if (pr > 0) {
                oled.fillCircle(ix, iy, pr, BLACK);
                oled.fillCircle(ix + pr/2, iy - pr/2, SPL_GLINT_R, WHITE);
            }
        }
    }
    for (int dx = -(int)rx; dx <= (int)rx; dx++) {
        float norm = (float)dx / rx;
        float dy   = ry * sqrtf(max(0.0f, 1.0f - norm*norm));
        int   py   = SPL_EYE_CY - (int)dy;
        if (py <= lidTop + 1)
            oled.drawPixel(SPL_EYE_CX + dx, py, WHITE);
    }
    for (int dx = -(int)rx; dx <= (int)rx; dx++) {
        float norm = (float)dx / rx;
        float dy   = ry * sqrtf(max(0.0f, 1.0f - norm*norm));
        int   py   = SPL_EYE_CY + (int)dy;
        if (py >= lidBot - 1)
            oled.drawPixel(SPL_EYE_CX + dx, py, WHITE);
    }
    if (squint > 0.65f)
        oled.drawLine(SPL_EYE_CX - (int)rx + 8, SPL_EYE_CY,
                      SPL_EYE_CX + (int)rx - 8, SPL_EYE_CY, WHITE);
    oled.display();
}

static void splashDelay(unsigned long ms)
{
    unsigned long t0 = millis();
    while ((millis() - t0) < ms) {
        statusBlinkPoll();
        delay(10);
    }
}

static void splSlideIris(float fromX, float toX, unsigned long durationMs) {
    const int steps = 24;
    unsigned long stepDelay = durationMs / steps;
    for (int i = 0; i <= steps; i++) {
        float ix = fromX + (toX - fromX) * splEase((float)i / steps);
        splDrawEye(0.0f, ix);
        statusBlinkPoll();
        delay(stepDelay);
    }
}

static void splBlinkClose(float iox) {
    unsigned long stepDelay = SPL_BLINK_CLOSE_MS / SPL_BLINK_STEPS;
    for (int i = 1; i <= SPL_BLINK_STEPS; i++) {
        splDrawEye((float)i / SPL_BLINK_STEPS, iox);
        statusBlinkPoll();
        delay(stepDelay);
    }
}

static void splBlinkOpen(float iox) {
    unsigned long stepDelay = SPL_BLINK_OPEN_MS / SPL_BLINK_STEPS;
    for (int i = SPL_BLINK_STEPS - 1; i >= 0; i--) {
        splDrawEye((float)i / SPL_BLINK_STEPS, iox);
        statusBlinkPoll();
        delay(stepDelay);
    }
}

void argus_splash()
{
    if (!g_oledOk) {
        Serial.println(F("[ARGUS] OLED not available -- splash skipped"));
        return;
    }
    Serial.println(F("[ARGUS] Running splash..."));
    oled.clearDisplay(); oled.dim(false); oled.display();
    splDrawEye(0.0f, 0.0f); splashDelay(800);
    splBlinkClose(0.0f); splashDelay(SPL_BLINK_HOLD_MS); splBlinkOpen(0.0f); splashDelay(250);
    splSlideIris(0.0f, -(float)SPL_TRAVEL, 300); splashDelay(150);
    splSlideIris(-(float)SPL_TRAVEL, (float)SPL_TRAVEL, 300); splashDelay(150);
    splSlideIris((float)SPL_TRAVEL, 0.0f, 300); splashDelay(300);
    splBlinkClose(0.0f); splashDelay(SPL_BLINK_HOLD_MS); splBlinkOpen(0.0f); splashDelay(400);
    oled.clearDisplay();
    oled.setTextColor(WHITE); oled.setTextWrap(false);
    oled.setTextSize(4); oled.setCursor(4, 10); oled.print(F("ARGUS"));
    oled.setTextSize(2); oledPrintCentred(FW_REVISION, 0, 46, OLED_W, 2);
    oled.display(); splashDelay(2000);
    oled.clearDisplay(); oled.display();
    Serial.println(F("[ARGUS] Splash complete"));
}

// ===========================================================================
//  Helpers
// ===========================================================================

void formatDuration(uint32_t sec, char *buf, uint8_t bufLen)
{
    uint32_t totalMin = sec / 60;
    uint8_t  s        = (uint8_t)(sec % 60);
    uint8_t  min      = (uint8_t)(totalMin % 60);
    uint32_t hr       = totalMin / 60;
    if (hr > 0)
        snprintf(buf, bufLen, "%luh %um %us", (unsigned long)hr, min, s);
    else if (min > 0)
        snprintf(buf, bufLen, "%um %us", min, s);
    else
        snprintf(buf, bufLen, "%us", s);
}

bool getTimeString(char *buf, uint8_t bufLen)
{
    if (!g_ntpSynced) { snprintf(buf, bufLen, "not synced"); return false; }
    struct tm ti;
    if (!getLocalTime(&ti)) { snprintf(buf, bufLen, "time error"); return false; }
    strftime(buf, bufLen, "%Y-%m-%d %H:%M:%S", &ti);
    return true;
}

time_t getEpoch()
{
    if (!g_ntpSynced) return 0;
    struct tm ti;
    if (!getLocalTime(&ti)) return 0;
    return mktime(&ti);
}

static void tempToJson(float tempF, char *buf, uint8_t bufLen)
{
    if (tempF > -999.0f)
        snprintf(buf, bufLen, "%.2f", tempF);
    else
        strncpy(buf, "null", bufLen);
}

static int buildSensorJson(char *buf, uint8_t bufLen)
{
    char tempABuf[12];
    tempToJson(g_tempA, tempABuf, sizeof(tempABuf));
    uint8_t di1gpio = (digitalRead(DI1_PIN) == LOW) ? 1 : 0;
    uint8_t ry1     = digitalRead(DO1_PIN);
    if (g_adsOk) {
        return snprintf(buf, bufLen,
            "\"voltage_0\":%.3f,"
            "\"voltage_1\":%.3f,"
            "\"temp1\":%s,"
            "\"di1\":%u,"
            "\"ry1\":%u",
            g_voltage[0], g_voltage[1], tempABuf, di1gpio, ry1);
    } else {
        return snprintf(buf, bufLen,
            "\"voltage_0\":null,"
            "\"voltage_1\":null,"
            "\"temp1\":%s,"
            "\"di1\":%u,"
            "\"ry1\":%u",
            tempABuf, di1gpio, ry1);
    }
}

// ===========================================================================
//  Link Alert
// ===========================================================================
static void linkAlertUpdate()
{
    if (!g_linkAlertEnabled) {
        if (g_linkAlertActive) {
            g_linkAlertActive = false;
            oled.clearDisplay(); oled.display();
            g_lastOledFlip = millis();
        }
        return;
    }

    bool linkDown = !g_srvrPathOk;

    if (linkDown && !g_linkAlertActive) {
        g_linkAlertActive = true;
        Serial.println(F("[LINKALERT] LINK DOWN -- showing alert screen"));
    } else if (!linkDown && g_linkAlertActive) {
        g_linkAlertActive = false;
        oled.clearDisplay(); oled.display();
        g_lastOledFlip = millis();
        Serial.println(F("[LINKALERT] Link restored -- resuming normal display"));
    }

    if (g_linkAlertActive) {
        static unsigned long lastAlertDraw = 0;
        static bool          showLinkDown  = true;
        const bool           brokerUp      = g_mqttConnected && g_mqtt.connected();
        const char          *downPart      = brokerUp ? "SRVR" : "MQTT";
        unsigned long now = millis();
        if ((now - lastAlertDraw) >= 2000UL) {
            lastAlertDraw = now;
            showLinkDown  = !showLinkDown;
            if (showLinkDown) {
                oled.clearDisplay();
                oled.setTextColor(SSD1306_WHITE);
                oled.setTextSize(3);
                int w = oledStrPixelWidth(downPart, 3);
                oled.setCursor((OLED_W - w) / 2, 8);
                oled.print(downPart);
                w = oledStrPixelWidth("DOWN", 3);
                oled.setCursor((OLED_W - w) / 2, 36);
                oled.print(F("DOWN"));
                oled.display();
                lcdPrint(brokerUp ? "*** SRVR DOWN **" : "*** MQTT DOWN **",
                         brokerUp ? "No server reply" : "Broker offline");
            } else {
                oledDrawDcnOnlyScreen();
                lcdPrint("DCN ONLY", "No Server Link");
            }
        }
    }
}

// ===========================================================================
//  Status LEDs
// ===========================================================================
void updateStatusLeds()
{
    digitalWrite(LINK_PIN,   g_srvrPathOk                  ? HIGH : LOW);
    digitalWrite(STATE1_PIN, (digitalRead(DI1_PIN) == LOW) ? HIGH : LOW);
}

// ===========================================================================
//  DCN -- Device Control Network
// ===========================================================================

uint8_t readDcnAddress()
{
    prefs.begin(DCN_ADDR_PREFS_NS, true);
    uint8_t stored = prefs.getUChar(DCN_ADDR_PREFS_KEY, DCN_ADDR_UNSET);
    prefs.end();
    if (stored != DCN_ADDR_UNSET) {
        Serial.print(F("[DCN] Using stored SETADDR address: "));
        if (stored < 10) Serial.print('0');
        Serial.println(stored);
        return stored;
    }
    Serial.println(F("[DCN] No stored address -- using default (91)"));
    return DCN_DEFAULT_ADDR;
}

bool parseDcnPacket(const char *pkt, uint8_t len,
                    char *payloadOut, uint8_t payloadMaxLen)
{
    if (len < 9)                               return false;
    if (pkt[0] != '/')                         return false;
    if (!isdigit(pkt[1]) || !isdigit(pkt[2]))  return false;
    if (!isdigit(pkt[3]) || !isdigit(pkt[4]))  return false;
    if (pkt[5] != ':')                         return false;
    if (toupper(pkt[len-1]) != 'X')            return false;
    if (toupper(pkt[len-2]) != 'X')            return false;
    if (pkt[len-3] != ':')                     return false;
    uint8_t toAddr = (pkt[3] - '0') * 10 + (pkt[4] - '0');
    if (toAddr != g_dcnAddr) return false;
    int payloadLen = (int)len - 9;
    if (payloadLen <= 0) return false;
    if (payloadLen >= (int)payloadMaxLen) payloadLen = (int)payloadMaxLen - 1;
    strncpy(payloadOut, pkt + 6, payloadLen);
    payloadOut[payloadLen] = '\0';
    return true;
}

void dcnRespond(const char *resp)
{
    Serial.println(resp);

    digitalWrite(DCN_DIR_PIN, HIGH);
    DCN_SERIAL.println(resp);
    DCN_SERIAL.flush();
    delayMicroseconds(1500);
    digitalWrite(DCN_DIR_PIN, LOW);

    espNowSend(resp, ESPNOW_ORIGIN_RS485 | ESPNOW_ORIGIN_ESPNOW);
}

void processLine(char *buf, uint8_t len, DcnSource src)
{
    // Update traffic indicator (Rev 90 bridge mode)
    if (g_opMode == OPMODE_BRIDGE) {
        if      (src == DCN_SRC_RS485)  { strncpy(g_dcnTrafficSrc, "RS4", sizeof(g_dcnTrafficSrc)); g_bridgeRxRs485++; }
        else if (src == DCN_SRC_ESPNOW) { strncpy(g_dcnTrafficSrc, "ENW", sizeof(g_dcnTrafficSrc)); g_bridgeRxEspNow++; }
        else                            { strncpy(g_dcnTrafficSrc, "USB", sizeof(g_dcnTrafficSrc)); g_bridgeRxUsb++; }
        g_dcnTrafficMs = millis();
    }

    // Cross-relay
    if (src == DCN_SRC_RS485) {
        dprint(F("[RELAY] RS485->ESPNOW: ")); dprintln(buf);
        espNowSend(buf, ESPNOW_ORIGIN_RS485);
        if (g_opMode == OPMODE_BRIDGE) { Serial.println(buf); g_bridgeTxUsb++; }
    } else if (src == DCN_SRC_ESPNOW) {
        dprint(F("[RELAY] ESPNOW->RS485: ")); dprintln(buf);
        digitalWrite(DCN_DIR_PIN, HIGH);
        DCN_SERIAL.println(buf);
        DCN_SERIAL.flush();
        delayMicroseconds(1500);
        digitalWrite(DCN_DIR_PIN, LOW);
        g_bridgeTxRs485++;
        if (g_opMode == OPMODE_BRIDGE) { Serial.println(buf); g_bridgeTxUsb++; }
    } else if (src == DCN_SRC_USB && g_opMode == OPMODE_BRIDGE) {
        // USB -> RS485 + ESP-NOW relay in bridge mode
        digitalWrite(DCN_DIR_PIN, HIGH);
        DCN_SERIAL.println(buf);
        DCN_SERIAL.flush();
        delayMicroseconds(1500);
        digitalWrite(DCN_DIR_PIN, LOW);
        g_bridgeTxRs485++;
        espNowSend(buf, ESPNOW_ORIGIN_RS485);
        g_bridgeTxEspNow++;
    }

    // Direct command shortcut: lines beginning "//"
    if (len >= 3 && buf[0] == '/' && buf[1] == '/') {
        char payload[80];
        uint8_t pLen = len - 2;
        if (pLen >= sizeof(payload)) pLen = sizeof(payload) - 1;
        strncpy(payload, buf + 2, pLen); payload[pLen] = '\0';
        for (uint8_t i = 0; payload[i]; i++) payload[i] = toupper(payload[i]);
        dprint(F("[DCN Direct] ")); dprintln(payload);
        executeCommand(payload);
        return;
    }

    // Standard DCN packet
    if (buf[0] == '/') {
        char payload[80];
        if (parseDcnPacket(buf, len, payload, sizeof(payload))) {
            uint8_t fromAddr = (buf[1] - '0') * 10 + (buf[2] - '0');
            g_dcnLastFrom = fromAddr;
            for (uint8_t i = 0; payload[i]; i++) payload[i] = toupper(payload[i]);
            dprint(F("[DCN] From="));
            if (fromAddr < 10) dprint('0'); dprint(fromAddr);
            dprint(F(" To="));
            if (g_dcnAddr < 10) dprint('0'); dprint(g_dcnAddr);
            dprint(F(" Cmd=")); dprintln(payload);
            executeCommand(payload);
        } else {
            if (src == DCN_SRC_RS485 || src == DCN_SRC_ESPNOW) return;
            dprint(F("[DCN] Not for us or invalid: ")); dprintln(buf);
        }
        return;
    }

    // Plain text command -- only from USB serial (both modes)
    if (src == DCN_SRC_RS485 || src == DCN_SRC_ESPNOW) return;
    for (uint8_t i = 0; i < len; i++) buf[i] = toupper(buf[i]);
    executeCommand(buf);
}

// ===========================================================================
//  OLED
// ===========================================================================

int oledStrPixelWidth(const char* s, int sz)  { return strlen(s) * 6 * sz; }

void oledPrintCentred(const char* s, int x, int y, int w, int sz)
{
    oled.setTextSize(sz);
    oled.setCursor(x + (w - oledStrPixelWidth(s, sz)) / 2, y);
    oled.print(s);
}

void oledDrawDcnOnlyScreen()
{
    oled.clearDisplay();
    oled.setTextColor(SSD1306_WHITE);
    oled.drawRect(0, 0, OLED_W, OLED_H, SSD1306_WHITE);
    oledPrintCentred("DCN ONLY", 0, BANNER_Y, OLED_W, 1);
    oled.drawLine(1, DIV_Y1, OLED_W-2, DIV_Y1, SSD1306_WHITE);
    oled.setTextSize(1);
    char buf[24];
    uint8_t di1 = (digitalRead(DI1_PIN) == LOW) ? 1 : 0;
    snprintf(buf, sizeof(buf), "DI1: %s", di1 ? "CLOSED" : "OPEN");
    oled.setCursor(4, 15); oled.print(buf);
    snprintf(buf, sizeof(buf), "V1:  %.2fV", g_voltage[0]);
    oled.setCursor(4, 27); oled.print(buf);
    snprintf(buf, sizeof(buf), "V2:  %.2fV", g_voltage[1]);
    oled.setCursor(4, 39); oled.print(buf);
    if (g_dsAOk && g_tempA > -999.0f)
        snprintf(buf, sizeof(buf), "TMP: %dF", (int)round(g_tempA));
    else
        snprintf(buf, sizeof(buf), "TMP: --");
    oled.setCursor(4, 51); oled.print(buf);
    oled.display();
}

// ---------------------------------------------------------------------------
//  oledDrawBridgeScreen -- Rev 90
//  Shown in BRIDGE mode: mode label, channel, per-interface counters.
// ---------------------------------------------------------------------------
void oledDrawBridgeScreen()
{
    oled.clearDisplay();
    oled.setTextColor(SSD1306_WHITE);
    oled.drawRect(0, 0, OLED_W, OLED_H, SSD1306_WHITE);
    oledPrintCentred("BRIDGE MODE", 0, BANNER_Y, OLED_W, 1);
    oled.drawLine(1, DIV_Y1, OLED_W-2, DIV_Y1, SSD1306_WHITE);
    oled.setTextSize(1);
    char buf[24];
    snprintf(buf, sizeof(buf), "CH: %u", g_bridgeChannel);
    oled.setCursor(4, 15); oled.print(buf);

    // Traffic indicator
    bool trafficActive = ((millis() - g_dcnTrafficMs) < BRIDGE_TRAFFIC_MS);
    if (trafficActive) {
        snprintf(buf, sizeof(buf), "RX:%s", g_dcnTrafficSrc);
    } else {
        snprintf(buf, sizeof(buf), "RX:--");
    }
    oled.setCursor(70, 15); oled.print(buf);

    snprintf(buf, sizeof(buf), "RS4 rx:%-5lu", (unsigned long)g_bridgeRxRs485);
    oled.setCursor(4, 27); oled.print(buf);
    snprintf(buf, sizeof(buf), "ENW rx:%-5lu", (unsigned long)g_bridgeRxEspNow);
    oled.setCursor(4, 37); oled.print(buf);
    snprintf(buf, sizeof(buf), "USB rx:%-5lu", (unsigned long)g_bridgeRxUsb);
    oled.setCursor(4, 47); oled.print(buf);

    // ESP-NOW status dot
    oled.fillCircle(OLED_W-6, BANNER_Y+3, 3, g_espNowOk ? SSD1306_WHITE : SSD1306_BLACK);
    if (!g_espNowOk) oled.drawCircle(OLED_W-6, BANNER_Y+3, 3, SSD1306_WHITE);

    oled.display();
}

void oledDrawLED(int cx, int cy, int r, bool on)
{
    if (on) {
        oled.fillCircle(cx, cy, r, SSD1306_WHITE);
        for (int i = 0; i < 8; i++) {
            float a  = i * PI / 4.0f;
            int   x0 = cx + (int)((r+1)*cos(a)), y0 = cy + (int)((r+1)*sin(a));
            int   x1 = cx + (int)((r+4)*cos(a)), y1 = cy + (int)((r+4)*sin(a));
            oled.drawLine(x0, y0, x1, y1, SSD1306_WHITE);
        }
    } else {
        oled.drawCircle(cx, cy, r, SSD1306_WHITE);
        oled.drawLine(cx-2, cy-2, cx+2, cy+2, SSD1306_WHITE);
        oled.drawLine(cx+2, cy-2, cx-2, cy+2, SSD1306_WHITE);
    }
}

void oledDrawLabelLED(const char* label, int qx, int qw, int qy, int qh, bool on)
{
    const int sz      = 2;
    const int textW   = oledStrPixelWidth(label, sz);
    const int textH   = 8 * sz;
    const int ledSpan = (LED_R + 4) * 2;
    const int groupW  = textW + LED_GAP + ledSpan;
    const int startX  = qx + (qw - groupW) / 2;
    oled.setTextSize(sz); oled.setTextColor(SSD1306_WHITE);
    oled.setCursor(startX, qy + (qh - textH) / 2);
    oled.print(label);
    oledDrawLED(startX + textW + LED_GAP + LED_R + 3, qy + qh/2, LED_R, on);
}

void oledDrawHeart(int cx, int cy)
{
    oled.fillCircle(cx-2, cy-1, 2, SSD1306_WHITE);
    oled.fillCircle(cx+2, cy-1, 2, SSD1306_WHITE);
    for (int row = 0; row < 4; row++) {
        int hw = 3 - row;
        oled.drawLine(cx-hw, cy+1+row, cx+hw, cy+1+row, SSD1306_WHITE);
    }
}

void oledUpdateHeart(unsigned long now)
{
    if (!g_heartVisible && (now - g_heartLastBeat >= HEART_PERIOD_MS))
        { g_heartVisible = true;  g_heartLastBeat = now; }
    if ( g_heartVisible && (now - g_heartLastBeat >= HEART_ON_MS))
        g_heartVisible = false;
}

void oledDrawPageDots(uint8_t page)
{
    int x1 = OLED_W-7, x2 = OLED_W-4, y = OLED_H-3;
    if (page == 0) { oled.fillRect(x1-1,y-1,2,2,SSD1306_WHITE); oled.drawPixel(x2,y,SSD1306_WHITE); }
    else           { oled.drawPixel(x1,y,SSD1306_WHITE);         oled.fillRect(x2-1,y-1,2,2,SSD1306_WHITE); }
}

void oledDrawScreen1()
{
    oled.setTextColor(SSD1306_WHITE);
    oled.drawRect(0, 0, OLED_W, OLED_H, SSD1306_WHITE);
    oledPrintCentred("ARGUS", 0, BANNER_Y, OLED_W, 1);
    if (g_heartVisible) oledDrawHeart(OLED_W-7, BANNER_Y+3);
    if (g_datalogEnabled && g_littleFsOk)
        oled.fillCircle(4, BANNER_Y+3, 2, SSD1306_WHITE);
    oled.drawLine(1, DIV_Y1, OLED_W-2, DIV_Y1, SSD1306_WHITE);
    oled.drawLine(1, DIV_Y2, OLED_W-2, DIV_Y2, SSD1306_WHITE);
    oled.drawLine(DIV_X, DIV_Y1+1, DIV_X, OLED_H-2, SSD1306_WHITE);
    oledDrawLabelLED("LNK", Q_LEFT_X,  Q_LEFT_W,  Q_TOP_Y, Q_H, g_srvrPathOk);
    oledDrawLabelLED("COR", Q_RIGHT_X, Q_RIGHT_W, Q_TOP_Y, Q_H, digitalRead(DI1_PIN)==LOW);
    oledPrintCentred("VOLTAGE", Q_LEFT_X, Q_BOT_Y+1, Q_LEFT_W, 1);
    char voltBuf[8]; snprintf(voltBuf, sizeof(voltBuf), "%.1fV", g_voltage[0]);
    oledPrintCentred(voltBuf, Q_LEFT_X, Q_BOT_Y+10, Q_LEFT_W, 2);
    oledPrintCentred("TEMP", Q_RIGHT_X, Q_BOT_Y+1, Q_RIGHT_W, 1);
    char tempBuf[8];
    if (g_dsAOk && g_tempA > -999.0f) snprintf(tempBuf, sizeof(tempBuf), "%dF", (int)round(g_tempA));
    else strncpy(tempBuf, "--F", sizeof(tempBuf));
    oledPrintCentred(tempBuf, Q_RIGHT_X, Q_BOT_Y+10, Q_RIGHT_W, 2);
    oledDrawPageDots(0);
}

void oledDrawScreen2()
{
    oled.setTextColor(SSD1306_WHITE);
    oled.drawRect(0, 0, OLED_W, OLED_H, SSD1306_WHITE);
    oledPrintCentred("Keyups", 0, 2, OLED_W, 1);
    char countBuf[10];
    snprintf(countBuf, sizeof(countBuf), "%lu", (unsigned long)g_eventCount);
    oled.setTextSize(2); oled.setTextColor(SSD1306_WHITE);
    int countW = strlen(countBuf) * 12;
    int countX = (OLED_W - countW) / 2;
    oled.setCursor(countX, 13); oled.print(countBuf);
    oledPrintCentred("Time", 0, 34, OLED_W, 1);
    char totBuf[24];
    uint32_t displaySec = g_totalSec;
    if (g_switchClosed) {
        uint64_t elapsed = (uint64_t)esp_timer_get_time() - g_switchClosedAt;
        displaySec += (uint32_t)(elapsed / 1000000ULL);
    }
    formatDuration(displaySec, totBuf, sizeof(totBuf));
    int totW = strlen(totBuf) * 12;
    if (totW > OLED_W - 4) {
        oledPrintCentred(totBuf, 0, 47, OLED_W, 1);
    } else {
        oled.setTextSize(2);
        int totX = (OLED_W - totW) / 2;
        oled.setCursor(totX, 45); oled.print(totBuf);
    }
    oledDrawPageDots(1);
}

void oledUpdate()
{
    if (!g_oledOk) return;
    if (g_splashSM != SPL_SM_IDLE) return;

    // Bridge mode uses its own screen
    if (g_opMode == OPMODE_BRIDGE) {
        static unsigned long lastBridgeDraw = 0;
        unsigned long now = millis();
        if ((now - lastBridgeDraw) >= OLED_DRAW_MS) {
            lastBridgeDraw = now;
            oledDrawBridgeScreen();
        }
        return;
    }

    if (g_linkAlertActive) return;
    unsigned long now = millis();
    oledUpdateHeart(now);
    if ((now - g_lastOledFlip) >= OLED_PAGE_FLIP_MS)
        { g_lastOledFlip = now; g_oledPage = (g_oledPage+1)%2; }
    static unsigned long lastDraw = 0;
    if ((now - lastDraw) >= OLED_DRAW_MS) {
        lastDraw = now;
        oled.clearDisplay();
        if (g_oledPage == 0) oledDrawScreen1(); else oledDrawScreen2();
        oled.display();
    }
}

// ===========================================================================
//  Non-blocking splash state machine
// ===========================================================================

void splashTrigger()
{
    if (!g_oledOk) return;
    g_splashSM      = SPL_SM_EYE_OPEN;
    g_splashPhaseMs = millis();
    g_splashStep    = 0;
    g_splashIrisX   = 0.0f;
    Serial.println(F("[SPLASH] Non-blocking splash triggered"));
}

void splashUpdate()
{
    if (g_splashSM == SPL_SM_IDLE) return;
    if (!g_oledOk)                 { g_splashSM = SPL_SM_IDLE; return; }

    unsigned long now     = millis();
    unsigned long elapsed = now - g_splashPhaseMs;

    const uint8_t  SLIDE_STEPS    = 24;
    const uint16_t SLIDE_TOTAL_MS = 300;
    const uint16_t SLIDE_STEP_MS  = SLIDE_TOTAL_MS / SLIDE_STEPS;
    const uint16_t BLINK_CLOSE_STEP_MS = SPL_BLINK_CLOSE_MS / SPL_BLINK_STEPS;
    const uint16_t BLINK_OPEN_STEP_MS  = SPL_BLINK_OPEN_MS  / SPL_BLINK_STEPS;

    switch (g_splashSM) {
        case SPL_SM_EYE_OPEN:
            if (g_splashStep == 0) { splDrawEye(0.0f, 0.0f); g_splashStep = 1; }
            if (elapsed >= 800UL) { g_splashSM = SPL_SM_BLINK1_CLOSE; g_splashPhaseMs = now; g_splashStep = 0; }
            break;
        case SPL_SM_BLINK1_CLOSE:
            if (elapsed >= (unsigned long)g_splashStep * BLINK_CLOSE_STEP_MS) {
                if (g_splashStep < SPL_BLINK_STEPS) { splDrawEye((float)(g_splashStep+1)/SPL_BLINK_STEPS, g_splashIrisX); g_splashStep++; }
                else { g_splashSM = SPL_SM_BLINK1_HOLD; g_splashPhaseMs = now; g_splashStep = 0; }
            }
            break;
        case SPL_SM_BLINK1_HOLD:
            if (elapsed >= SPL_BLINK_HOLD_MS) { g_splashSM = SPL_SM_BLINK1_OPEN; g_splashPhaseMs = now; g_splashStep = 0; }
            break;
        case SPL_SM_BLINK1_OPEN:
            if (elapsed >= (unsigned long)g_splashStep * BLINK_OPEN_STEP_MS) {
                if (g_splashStep < SPL_BLINK_STEPS) { splDrawEye((float)(SPL_BLINK_STEPS-1-(int)g_splashStep)/SPL_BLINK_STEPS, g_splashIrisX); g_splashStep++; }
                else { g_splashSM = SPL_SM_PAUSE1; g_splashPhaseMs = now; g_splashStep = 0; }
            }
            break;
        case SPL_SM_PAUSE1:
            if (elapsed >= 250UL) { g_splashSM = SPL_SM_SLIDE_L; g_splashPhaseMs = now; g_splashStep = 0; }
            break;
        case SPL_SM_SLIDE_L:
            if (elapsed >= (unsigned long)g_splashStep * SLIDE_STEP_MS) {
                if (g_splashStep <= SLIDE_STEPS) { float t = splEase((float)g_splashStep/SLIDE_STEPS); g_splashIrisX = -(float)SPL_TRAVEL*t; splDrawEye(0.0f, g_splashIrisX); g_splashStep++; }
                else { g_splashIrisX = -(float)SPL_TRAVEL; g_splashSM = SPL_SM_PAUSE2; g_splashPhaseMs = now; g_splashStep = 0; }
            }
            break;
        case SPL_SM_PAUSE2:
            if (elapsed >= 150UL) { g_splashSM = SPL_SM_SLIDE_LR; g_splashPhaseMs = now; g_splashStep = 0; }
            break;
        case SPL_SM_SLIDE_LR:
            if (elapsed >= (unsigned long)g_splashStep * SLIDE_STEP_MS) {
                if (g_splashStep <= SLIDE_STEPS) { float t = splEase((float)g_splashStep/SLIDE_STEPS); g_splashIrisX = -(float)SPL_TRAVEL + (2.0f*(float)SPL_TRAVEL)*t; splDrawEye(0.0f, g_splashIrisX); g_splashStep++; }
                else { g_splashIrisX = (float)SPL_TRAVEL; g_splashSM = SPL_SM_PAUSE3; g_splashPhaseMs = now; g_splashStep = 0; }
            }
            break;
        case SPL_SM_PAUSE3:
            if (elapsed >= 150UL) { g_splashSM = SPL_SM_SLIDE_RC; g_splashPhaseMs = now; g_splashStep = 0; }
            break;
        case SPL_SM_SLIDE_RC:
            if (elapsed >= (unsigned long)g_splashStep * SLIDE_STEP_MS) {
                if (g_splashStep <= SLIDE_STEPS) { float t = splEase((float)g_splashStep/SLIDE_STEPS); g_splashIrisX = (float)SPL_TRAVEL*(1.0f-t); splDrawEye(0.0f, g_splashIrisX); g_splashStep++; }
                else { g_splashIrisX = 0.0f; g_splashSM = SPL_SM_PAUSE4; g_splashPhaseMs = now; g_splashStep = 0; }
            }
            break;
        case SPL_SM_PAUSE4:
            if (elapsed >= 300UL) { g_splashSM = SPL_SM_BLINK2_CLOSE; g_splashPhaseMs = now; g_splashStep = 0; }
            break;
        case SPL_SM_BLINK2_CLOSE:
            if (elapsed >= (unsigned long)g_splashStep * BLINK_CLOSE_STEP_MS) {
                if (g_splashStep < SPL_BLINK_STEPS) { splDrawEye((float)(g_splashStep+1)/SPL_BLINK_STEPS, g_splashIrisX); g_splashStep++; }
                else { g_splashSM = SPL_SM_BLINK2_HOLD; g_splashPhaseMs = now; g_splashStep = 0; }
            }
            break;
        case SPL_SM_BLINK2_HOLD:
            if (elapsed >= SPL_BLINK_HOLD_MS) { g_splashSM = SPL_SM_BLINK2_OPEN; g_splashPhaseMs = now; g_splashStep = 0; }
            break;
        case SPL_SM_BLINK2_OPEN:
            if (elapsed >= (unsigned long)g_splashStep * BLINK_OPEN_STEP_MS) {
                if (g_splashStep < SPL_BLINK_STEPS) { splDrawEye((float)(SPL_BLINK_STEPS-1-(int)g_splashStep)/SPL_BLINK_STEPS, g_splashIrisX); g_splashStep++; }
                else { g_splashSM = SPL_SM_PAUSE5; g_splashPhaseMs = now; g_splashStep = 0; }
            }
            break;
        case SPL_SM_PAUSE5:
            if (elapsed >= 400UL) {
                oled.clearDisplay();
                oled.setTextColor(WHITE); oled.setTextWrap(false);
                oled.setTextSize(4); oled.setCursor(4, 10); oled.print(F("ARGUS"));
                oled.setTextSize(2); oledPrintCentred(FW_REVISION, 0, 46, OLED_W, 2);
                oled.display();
                g_splashSM = SPL_SM_TEXT; g_splashPhaseMs = now;
            }
            break;
        case SPL_SM_TEXT:
            if (elapsed >= 2000UL) { g_splashSM = SPL_SM_DONE; }
            break;
        case SPL_SM_DONE:
            oled.clearDisplay(); oled.display();
            g_lastOledFlip = millis(); g_splashSM = SPL_SM_IDLE;
            Serial.println(F("[SPLASH] Complete -- resuming normal OLED operation"));
            break;
        default:
            g_splashSM = SPL_SM_IDLE;
            break;
    }
}

// ===========================================================================
//  oledInit
// ===========================================================================
void oledDrawBootScreen()
{
    if (!g_oledOk) return;
    oled.clearDisplay(); oled.dim(false); oled.setTextColor(SSD1306_WHITE);
    oled.setTextSize(BOOT_TEXT_SZ);
    oled.setCursor(4, BOOT_WIFI_Y);  oled.print(F("WiFi"));
    oled.setCursor(4, BOOT_MQTT_Y);  oled.print(F("MQTT"));
    oled.setCursor(4, BOOT_SRVR_Y);  oled.print(F("SRVR"));
    oled.setCursor(4, BOOT_READY_Y); oled.print(F("    "));
    oled.display();
}

void oledInit()
{
    Serial.print(F("[OLED] Scanning 0x3C... "));
    if (oledBegin() < 0) { g_oledOk = false; return; }
    g_oledOk        = true;
    g_heartLastBeat = millis();
    g_lastOledFlip  = millis();
    oledDrawBootScreen();
    Serial.println(F("[OLED] Boot screen displayed"));
}

void oledBootStatus(uint8_t lineY, const char *text)
{
    if (!g_oledOk) return;
    oled.fillRect(0, lineY, OLED_W, 16, SSD1306_BLACK);
    oled.setTextSize(BOOT_TEXT_SZ); oled.setTextColor(SSD1306_WHITE);
    oled.setCursor(4, lineY); oled.print(text);
    oled.display();
}

// ===========================================================================
//  Sensors
// ===========================================================================

void sensorsInit()
{
    Serial.print(F("[ADS1115] Scanning 0x48... "));
    ads.setGain(ADS_GAIN);
    if (ads.begin(ADS_I2C_ADDR)) {
        g_adsOk = true;
        Serial.println(F("FOUND -- continuous mode ch0"));
        ads.startADCReading(ADS1X15_REG_CONFIG_MUX_SINGLE_0, /*continuous=*/true);
        g_adsActiveCh = 0;
    } else {
        Serial.println(F("NOT FOUND -- voltage readings skipped"));
    }
    dsA.begin();
    dsA.setWaitForConversion(false);
    g_dsAOk = (dsA.getDeviceCount() > 0);
    Serial.print(F("[DS18B20] TEMP1 GPIO10: ")); Serial.print(dsA.getDeviceCount());
    Serial.println(g_dsAOk ? F(" sensor(s) found") : F(" -- NOT FOUND"));
}

void readVoltages()
{
    if (!g_adsOk) return;
    int16_t raw = ads.getLastConversionResults();
    float   v   = ads.computeVolts(raw) * ADS_CAL[g_adsActiveCh];
    if (v > -0.1f && v < 0.0f) v = 0.0f;
    g_voltage[g_adsActiveCh] = v;
    g_adsActiveCh = (g_adsActiveCh == 0) ? 1 : 0;
    uint16_t mux = (g_adsActiveCh == 0) ? ADS1X15_REG_CONFIG_MUX_SINGLE_0
                                         : ADS1X15_REG_CONFIG_MUX_SINGLE_1;
    ads.startADCReading(mux, /*continuous=*/true);
}

void tempRequestConversion()
{
    if (!g_dsAOk) return;
    dsA.requestTemperatures();
    g_tempPending     = true;
    g_tempRequestedAt = millis();
}

void tempCollectResult()
{
    if (!g_dsAOk || !g_tempPending) return;
    float t = dsA.getTempCByIndex(0);
    g_tempA       = (t == DEVICE_DISCONNECTED_C) ? -999.0f : (t * 9.0f / 5.0f + 32.0f);
    g_tempPending = false;
}

// ===========================================================================
//  Counter persistence
// ===========================================================================

static void countersSave()
{
    g_countersDirty   = true;
    g_countersDirtyMs = millis();
}

static void countersSaveNow()
{
    prefs.begin(CTR_PREFS_NS, false);
    prefs.putULong(CTR_PREFS_COUNT,     (unsigned long)g_eventCount);
    prefs.putULong(CTR_PREFS_TOTAL_SEC, (unsigned long)g_totalSec);
    prefs.end();
    g_countersDirty = false;
}

static void countersSavePoll()
{
    if (!g_countersDirty) return;
    if ((millis() - g_countersDirtyMs) < COUNTER_SAVE_INTERVAL_MS) return;
    countersSaveNow();
    dprint(F("[NVS] Counters saved count=")); dprint(g_eventCount);
    dprint(F(" totalSec=")); dprintln(g_totalSec);
}

static void countersLoad()
{
    prefs.begin(CTR_PREFS_NS, true);
    g_eventCount = (uint32_t)prefs.getULong(CTR_PREFS_COUNT,     0UL);
    g_totalSec   = (uint32_t)prefs.getULong(CTR_PREFS_TOTAL_SEC, 0UL);
    prefs.end();
    Serial.print(F("[NVS] Restored count=")); Serial.print(g_eventCount);
    Serial.print(F(" totalSec=")); Serial.println(g_totalSec);
}

// ===========================================================================
//  Event handling
// ===========================================================================

void onSwitchClosed()
{
    g_switchClosedAt = (uint64_t)esp_timer_get_time();
    g_eventCount++;
    char timeStr[24]; getTimeString(timeStr, sizeof(timeStr));
    strncpy(g_lastEventTime, timeStr, sizeof(g_lastEventTime));
    dprint(F("\nEVENT #")); dprint(g_eventCount);
    dprint(F(" | Time: ")); dprintln(timeStr);
    eepromWriteEvent((uint32_t)getEpoch(), g_eventCount, 0, g_totalSec);
    httpPostClosed(timeStr);
    mqttPublishStatus();
    mqttPublishHeartbeat();
    countersSave();
}

void onSwitchOpened()
{
    uint64_t now        = (uint64_t)esp_timer_get_time();
    uint64_t durationUs = now - g_switchClosedAt;
    if (durationUs < MIN_PULSE_US) return;
    uint32_t durationSec  = (uint32_t)(durationUs / 1000000ULL);
    g_totalSec           += durationSec;
    g_lastDurationSec     = durationSec;
    char durBuf[24], totBuf[24];
    formatDuration(durationSec, durBuf, sizeof(durBuf));
    formatDuration(g_totalSec,  totBuf, sizeof(totBuf));
    dprint(F("[Event] Duration: ")); dprint(durBuf);
    dprint(F(" | Total: ")); dprintln(totBuf);

    if (g_eepromOk && g_eepromRecordCount > 0) {
        uint16_t lastPtr = (g_eepromWritePtr == 0) ? (MAX_RECORDS - 1) : (g_eepromWritePtr - 1);
        uint16_t addr    = (uint16_t)(RECORD_START_ADDR + (uint32_t)lastPtr * RECORD_SIZE);
        uint8_t  patch[8];
        patch[0] = (uint8_t)(durationSec >> 24); patch[1] = (uint8_t)(durationSec >> 16);
        patch[2] = (uint8_t)(durationSec >> 8);  patch[3] = (uint8_t)(durationSec);
        patch[4] = (uint8_t)(g_totalSec   >> 24); patch[5] = (uint8_t)(g_totalSec   >> 16);
        patch[6] = (uint8_t)(g_totalSec   >> 8);  patch[7] = (uint8_t)(g_totalSec);
        eepromWriteBytes(addr + 8, patch, 8);
    }

    countersSave();
    char timeStr[24]; getTimeString(timeStr, sizeof(timeStr));
    httpPostEvent(durationSec, g_totalSec, timeStr);
    mqttPublishStatus();
    mqttPublishHeartbeat();
}

void onResetAsserted()
{
    g_eventCount = 0; g_totalSec = 0; g_lastDurationSec = 0;
    strncpy(g_lastEventTime, "none", sizeof(g_lastEventTime));
    countersSaveNow();
    datalogFlushBuffer();
    eepromClear(); httpPostReset();
    char resp[64];
    snprintf(resp, sizeof(resp), "/%02d%02d:RESET,DL1,%s,OK:XX", g_dcnAddr, g_dcnLastFrom, g_uuid);
    dcnRespond(resp);
    dprintln(F("RESET -- counters and EEPROM log cleared"));
}

void printStatus()
{
    char totBuf[24], timeStr[24];
    formatDuration(g_totalSec, totBuf, sizeof(totBuf));
    getTimeString(timeStr, sizeof(timeStr));
    dprint(F("STATUS | Time: ")); dprint(timeStr);
    dprint(F(" | Events: ")); dprint(g_eventCount);
    dprint(F(" | Total Duration: ")); dprintln(totBuf);
    httpPostStatus();
    mqttPublishStatus();
    mqttPublishHeartbeat();
}

// ===========================================================================
//  pollInputs
// ===========================================================================
void pollInputs()
{
    bool rawEvent = (digitalRead(DI1_PIN) == LOW);
    bool rawReset = (digitalRead(EVENTRESET_PIN) == LOW);
    if (rawEvent != g_switchClosed) {
        g_eventDbCount++;
        if (g_eventDbCount >= DEBOUNCE_COUNTS)
            { g_eventDbCount = 0; g_switchClosed = rawEvent;
              if (g_switchClosed) onSwitchClosed(); else onSwitchOpened(); }
    } else g_eventDbCount = 0;
    if (rawReset != g_resetActive) {
        g_resetDbCount++;
        if (g_resetDbCount >= DEBOUNCE_COUNTS)
            { g_resetDbCount = 0; g_resetActive = rawReset;
              if (g_resetActive) onResetAsserted(); }
    } else g_resetDbCount = 0;
    static bool     ssLastState = false;
    static uint8_t  ssDbCount   = 0;
    bool rawSS = (digitalRead(STARTSTOP_PIN) == LOW);
    if (rawSS != ssLastState) {
        ssDbCount++;
        if (ssDbCount >= DEBOUNCE_COUNTS) {
            ssDbCount = 0; ssLastState = rawSS;
            if (ssLastState) { dprintln(F("[Button] STARTSTOP pressed")); onSwitchClosed(); }
            else             { dprintln(F("[Button] STARTSTOP released")); onSwitchOpened(); }
        }
    } else { ssDbCount = 0; }
}

// ===========================================================================
//  EEPROM (24LC512)
// ===========================================================================

bool eepromWriteBytes(uint16_t addr, const uint8_t *buf, uint8_t len)
{
    Wire.beginTransmission(EEPROM_I2C_ADDR);
    Wire.write((uint8_t)(addr >> 8)); Wire.write((uint8_t)(addr & 0xFF));
    for (uint8_t i = 0; i < len; i++) Wire.write(buf[i]);
    bool ok = (Wire.endTransmission() == 0);
    delay(EEPROM_WRITE_DELAY); return ok;
}

static bool eepromReadBytes(uint16_t addr, uint8_t *buf, uint8_t len)
{
    Wire.beginTransmission(EEPROM_I2C_ADDR);
    Wire.write((uint8_t)(addr >> 8)); Wire.write((uint8_t)(addr & 0xFF));
    if (Wire.endTransmission() != 0) return false;
    uint8_t got = Wire.requestFrom((uint8_t)EEPROM_I2C_ADDR, len);
    for (uint8_t i = 0; i < got; i++) buf[i] = Wire.read();
    return (got == len);
}

static void eepromWriteHeader()
{
    uint8_t hdr[HEADER_SIZE];
    hdr[0] = EEPROM_MAGIC_0; hdr[1] = EEPROM_MAGIC_1;
    hdr[2] = (uint8_t)(g_eepromWritePtr >> 8);   hdr[3] = (uint8_t)(g_eepromWritePtr & 0xFF);
    hdr[4] = (uint8_t)(g_eepromRecordCount >> 8); hdr[5] = (uint8_t)(g_eepromRecordCount & 0xFF);
    hdr[6] = 0xFF; hdr[7] = 0xFF;
    eepromWriteBytes(HEADER_ADDR, hdr, HEADER_SIZE);
}

void eepromInit()
{
    Serial.print(F("[EEPROM] Scanning 0x50... "));
    Wire.beginTransmission(EEPROM_I2C_ADDR);
    if (Wire.endTransmission() != 0) { Serial.println(F("NOT FOUND")); g_eepromOk = false; return; }
    Serial.println(F("FOUND"));
    uint8_t hdr[HEADER_SIZE];
    if (eepromReadBytes(HEADER_ADDR, hdr, HEADER_SIZE)
        && hdr[0] == EEPROM_MAGIC_0 && hdr[1] == EEPROM_MAGIC_1) {
        g_eepromWritePtr    = ((uint16_t)hdr[2] << 8) | hdr[3];
        g_eepromRecordCount = ((uint16_t)hdr[4] << 8) | hdr[5];
        if (g_eepromWritePtr    >= MAX_RECORDS) g_eepromWritePtr    = 0;
        if (g_eepromRecordCount >  MAX_RECORDS) g_eepromRecordCount = MAX_RECORDS;
        Serial.print(F("[EEPROM] Resumed -- records=")); Serial.print(g_eepromRecordCount);
        Serial.print(F(" writePtr=")); Serial.println(g_eepromWritePtr);
    } else {
        Serial.println(F("[EEPROM] No valid header -- initialising..."));
        g_eepromWritePtr = 0; g_eepromRecordCount = 0;
        eepromWriteHeader();
    }
    g_eepromOk = true;
}

void eepromClear()
{
    if (!g_eepromOk) return;
    g_eepromWritePtr = 0; g_eepromRecordCount = 0;
    eepromWriteHeader(); dprintln(F("[EEPROM] Log cleared"));
}

void eepromWriteEvent(uint32_t epoch, uint32_t eventNum,
                      uint32_t durationSec, uint32_t totalSec)
{
    if (!g_eepromOk) return;
    uint16_t addr = (uint16_t)(RECORD_START_ADDR + (uint32_t)g_eepromWritePtr * RECORD_SIZE);
    uint8_t buf[RECORD_SIZE]; memset(buf, 0xFF, RECORD_SIZE);
    buf[0]  = (uint8_t)(epoch>>24);       buf[1]  = (uint8_t)(epoch>>16);
    buf[2]  = (uint8_t)(epoch>>8);        buf[3]  = (uint8_t)(epoch);
    buf[4]  = (uint8_t)(eventNum>>24);    buf[5]  = (uint8_t)(eventNum>>16);
    buf[6]  = (uint8_t)(eventNum>>8);     buf[7]  = (uint8_t)(eventNum);
    buf[8]  = (uint8_t)(durationSec>>24); buf[9]  = (uint8_t)(durationSec>>16);
    buf[10] = (uint8_t)(durationSec>>8);  buf[11] = (uint8_t)(durationSec);
    buf[12] = (uint8_t)(totalSec>>24);    buf[13] = (uint8_t)(totalSec>>16);
    buf[14] = (uint8_t)(totalSec>>8);     buf[15] = (uint8_t)(totalSec);
    eepromWriteBytes(addr, buf, RECORD_SIZE);
    g_eepromWritePtr = (g_eepromWritePtr + 1) % MAX_RECORDS;
    if (g_eepromRecordCount < MAX_RECORDS) g_eepromRecordCount++;
    eepromWriteHeader();
}

bool eepromReadRecord(uint16_t index, uint32_t &epoch, uint32_t &eventNum,
                      uint32_t &durationSec, uint32_t &totalSec)
{
    if (!g_eepromOk || index >= g_eepromRecordCount) return false;
    uint16_t oldestPtr = (g_eepromRecordCount < MAX_RECORDS) ? 0 : g_eepromWritePtr;
    uint16_t recPtr    = (oldestPtr + index) % MAX_RECORDS;
    uint16_t addr      = (uint16_t)(RECORD_START_ADDR + (uint32_t)recPtr * RECORD_SIZE);
    uint8_t buf[RECORD_SIZE];
    if (!eepromReadBytes(addr, buf, RECORD_SIZE)) return false;
    epoch       = ((uint32_t)buf[0]<<24)|((uint32_t)buf[1]<<16)|((uint32_t)buf[2]<<8)|buf[3];
    eventNum    = ((uint32_t)buf[4]<<24)|((uint32_t)buf[5]<<16)|((uint32_t)buf[6]<<8)|buf[7];
    durationSec = ((uint32_t)buf[8]<<24)|((uint32_t)buf[9]<<16)|((uint32_t)buf[10]<<8)|buf[11];
    totalSec    = ((uint32_t)buf[12]<<24)|((uint32_t)buf[13]<<16)|((uint32_t)buf[14]<<8)|buf[15];
    return true;
}

// ===========================================================================
//  NTP
// ===========================================================================

void ntpInit()
{
    if (!g_wifiConnected) return;
    configTime(TZ_OFFSET_SEC, TZ_DST_SEC, NTP_SERVER1, NTP_SERVER2);
    Serial.print(F("[NTP] Syncing"));
    unsigned long startMs = millis(); struct tm ti;
    while (!getLocalTime(&ti)) {
        if ((millis()-startMs) >= NTP_SYNC_TIMEOUT_MS)
            { Serial.println(F("\n[NTP] Sync FAILED")); return; }
        delay(200); Serial.print('.');
    }
    g_ntpSynced     = true;
    g_ntpLastSyncMs = millis();
    char tbuf[24]; strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%S", &ti);
    Serial.println(F("")); Serial.print(F("[NTP] Synced -- ")); Serial.println(tbuf);
}

static void ntpSyncIfNeeded()
{
    if (!g_wifiConnected) return;
    if (g_ntpLastSyncMs == 0) return;
    unsigned long now = millis();
    if ((now - g_ntpLastSyncMs) < NTP_RESYNC_MS) return;
    Serial.print(F("[NTP] Periodic re-sync... "));
    struct tm ti;
    if (getLocalTime(&ti)) {
        char tbuf[24]; strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%S", &ti);
        Serial.println(tbuf);
        g_ntpSynced     = true;
        g_ntpLastSyncMs = now;
    } else {
        Serial.println(F("FAILED"));
    }
}

// ===========================================================================
//  HTTP POST
// ===========================================================================

static void httpDoPost(const char *payload)
{
    if (!g_wifiConnected) return;
    WiFiClientSecure secureClient; secureClient.setInsecure();
    secureClient.setTimeout(HTTP_TIMEOUT_MS / 1000);
    HTTPClient http;
    http.begin(secureClient, HTTP_POST_URL);
    http.addHeader(F("Content-Type"),    F("application/json"));
    http.addHeader(F("X-RB-Demo-Token"), F(HTTP_DEMO_TOKEN));
    http.setTimeout(HTTP_TIMEOUT_MS);
    dprint(F("[HTTP] POST -> ")); dprint(F(HTTP_POST_URL)); dprint(F(" ... "));
    int httpCode = http.POST((uint8_t *)payload, strlen(payload));
    http.end();
    getTimeString(g_lastPostTime, sizeof(g_lastPostTime));
    if (httpCode > 0) {
        g_lastPostOk = (httpCode == 200 || httpCode == 201);
        dprint(F("HTTP ")); dprint(httpCode);
        if (g_lastPostOk) dprint(F(" -- OK")); dprintln();
    } else { g_lastPostOk = false; dprint(F("FAILED -- ")); dprintln(http.errorToString(httpCode)); }
}

void httpPostClosed(const char *timeStr)
{
    char sensor[192]; buildSensorJson(sensor, sizeof(sensor));
    char payload[400];
    snprintf(payload, sizeof(payload),
        "{\"uuid\":\"%s\",\"type\":\"closed\",\"event\":%lu,\"time\":\"%s\",%s,\"ip\":\"%s\"}",
        g_uuid, (unsigned long)g_eventCount, timeStr, sensor, WiFi.localIP().toString().c_str());
    httpDoPost(payload);
}

void httpPostEvent(uint32_t durationSec, uint32_t totalSec, const char *timeStr)
{
    char sensor[192]; buildSensorJson(sensor, sizeof(sensor));
    char payload[400];
    snprintf(payload, sizeof(payload),
        "{\"uuid\":\"%s\",\"type\":\"open\",\"event\":%lu,\"duration_s\":%lu,\"total_s\":%lu,"
        "\"time\":\"%s\",%s,\"ip\":\"%s\"}",
        g_uuid, (unsigned long)g_eventCount, (unsigned long)durationSec, (unsigned long)totalSec,
        timeStr, sensor, WiFi.localIP().toString().c_str());
    httpDoPost(payload);
}

void httpPostStatus()
{
    char sensor[192]; buildSensorJson(sensor, sizeof(sensor));
    char payload[400]; char timeStr[24]; getTimeString(timeStr, sizeof(timeStr));
    snprintf(payload, sizeof(payload),
        "{\"uuid\":\"%s\",\"type\":\"status\",\"events\":%lu,\"total_s\":%lu,"
        "\"time\":\"%s\",\"rssi\":%d,%s,\"ip\":\"%s\"}",
        g_uuid, (unsigned long)g_eventCount, (unsigned long)g_totalSec,
        timeStr, WiFi.RSSI(), sensor, WiFi.localIP().toString().c_str());
    httpDoPost(payload);
}

void httpPostReset()
{
    char payload[96]; char timeStr[24]; getTimeString(timeStr, sizeof(timeStr));
    snprintf(payload, sizeof(payload),
        "{\"uuid\":\"%s\",\"type\":\"reset\",\"time\":\"%s\"}", g_uuid, timeStr);
    httpDoPost(payload);
}

// ===========================================================================
//  MQTT
// ===========================================================================

void mqttBuildTopics()
{
    if (g_mqttTopicsBuilt) return;
    uint8_t mac[6]; WiFi.macAddress(mac);
    snprintf(g_deviceId, sizeof(g_deviceId), "%02x%02x%02x%02x%02x%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    snprintf(g_topicStatus,    sizeof(g_topicStatus),    "%s/%s/status",     MQTT_TOPIC_ROOT, g_uuid);
    snprintf(g_topicHeartbeat, sizeof(g_topicHeartbeat), "%s/%s/heartbeat",  MQTT_TOPIC_ROOT, g_uuid);
    snprintf(g_topicLwt,       sizeof(g_topicLwt),       "%s/%s/lwt",        MQTT_TOPIC_ROOT, g_uuid);
    snprintf(g_topicStatusAck, sizeof(g_topicStatusAck), "%s/%s/status/ack", MQTT_TOPIC_ROOT, g_uuid);
    snprintf(g_topicCmdWild,   sizeof(g_topicCmdWild),   "%s/%s/cmd/#",      MQTT_TOPIC_ROOT, g_uuid);
    snprintf(g_topicCmdBase,   sizeof(g_topicCmdBase),   "%s/%s/cmd",        MQTT_TOPIC_ROOT, g_uuid);
    g_mqttTopicsBuilt = true;
    Serial.print(F("[MQTT] UUID: ")); Serial.println(g_uuid);
}

void mqttPublish(const char *topic, const char *payload, bool retain)
{
    if (!g_mqttConnected) return;
    bool ok = g_mqtt.publish(topic, payload, retain);
    getTimeString(g_lastMqttTime, sizeof(g_lastMqttTime));
    g_lastMqttOk = ok;
    dprint(F("[MQTT] PUB ")); dprint(topic);
    dprint(F(" -> ")); dprint(ok ? F("OK") : F("FAILED"));
    dprint(F("  payload=[")); dprint(payload); dprintln(F("]"));
}

static void mqttHandleStatusAck(const char *payload, unsigned int length)
{
    char buf[512];
    uint16_t copyLen = (length < sizeof(buf)-1) ? (uint16_t)length : (uint16_t)(sizeof(buf)-1);
    memcpy(buf, payload, copyLen); buf[copyLen] = '\0';

    static const char ACK_TYPE[] = "server_status_ack";
    if (!strstr(buf, ACK_TYPE)) return;
    if (!strstr(buf, g_uuid)) { dprintln(F("[ACK] Ignored -- device_id mismatch")); return; }

    static const char PING_KEY[] = "status_ping_id";
    char *pingPos = strstr(buf, PING_KEY);
    if (!pingPos) return;
    char *colon = strchr(pingPos + strlen(PING_KEY), ':');
    if (!colon) return;
    char *valStart = strchr(colon + 1, '"');
    if (!valStart) return;
    valStart++;
    char *valEnd = strchr(valStart, '"');
    if (!valEnd) return;

    char receivedPingId[36]; memset(receivedPingId, 0, sizeof(receivedPingId));
    uint8_t idLen = (uint8_t)(valEnd - valStart);
    if (idLen >= sizeof(receivedPingId)) return;
    memcpy(receivedPingId, valStart, idLen);

    if (!g_pendingPingActive) return;
    if (strcmp(receivedPingId, g_pendingPingId) != 0) return;

    uint64_t nowUs = (uint64_t)esp_timer_get_time();
    g_lastAckRttMs      = (uint32_t)((nowUs - g_pendingPingSentUs) / 1000ULL);
    strncpy(g_lastAckPingId, receivedPingId, sizeof(g_lastAckPingId) - 1);
    g_lastAckReceivedMs = millis();
    g_pendingPingActive = false;
    g_srvrAckMissCount  = 0;

    if (!g_srvrPathOk) {
        g_srvrPathOk = true;
        digitalWrite(LINK_PIN, HIGH);
        Serial.println(F("[ACK] Server path RESTORED -- LINK LED ON"));
        if (!g_bootStatusSolid && g_wifiConnected && g_mqttConnected) {
            g_bootStatusSolid = true;
            digitalWrite(STATUS_PIN, HIGH);
            Serial.println(F("[STATUS] All paths UP -- STATUS LED solid"));
        }
    }
    Serial.print(F("[ACK] RTT: ")); Serial.print(g_lastAckRttMs); Serial.println(F(" ms"));
}

void mqttCallback(char *topic, byte *payload, unsigned int length)
{
    char buf[64];
    uint8_t copyLen = (length < sizeof(buf)-1) ? (uint8_t)length : (uint8_t)(sizeof(buf)-1);
    memcpy(buf, payload, copyLen); buf[copyLen] = '\0';

    dprint(F("[MQTT] RX topic=")); dprint(topic);
    dprint(F(" payload=[")); dprint(buf); dprintln(F("]"));

    if (strcmp(topic, g_topicStatusAck) == 0) {
        mqttHandleStatusAck((const char *)payload, length);
        return;
    }

    size_t cmdBaseLen = strlen(g_topicCmdBase);
    if (strncmp(topic, g_topicCmdBase, cmdBaseLen) != 0) return;
    const char *sub = topic + cmdBaseLen;
    if (*sub == '/') sub++;

    if (strcmp(sub, "relay/set") == 0) {
        if      (strcmp(buf, "1") == 0) { relaySet(1); dcnSendUpdate(); }
        else if (strcmp(buf, "0") == 0) { relaySet(0); dcnSendUpdate(); }
        else return;
        mqttPublishStatus();
        mqttPublishHeartbeat();
        return;
    }

    dprint(F("[MQTT] Unknown cmd sub-topic: ")); dprintln(sub);
}

static bool mqttConnect()
{
    char clientId[48]; snprintf(clientId, sizeof(clientId), "argus-%s", g_uuid);
    g_mqtt.setKeepAlive(MQTT_KEEPALIVE_S);
    bool ok = g_mqtt.connect(clientId, g_mqttServer->user, g_mqttServer->pass,
                              g_topicLwt, 1, true, "offline");
    if (ok) {
        g_mqttConnected = true;
        mqttPublish(g_topicLwt, "online", true);
        bool subCmd = g_mqtt.subscribe(g_topicCmdWild, 1);
        g_relayListenerReady = subCmd;
        bool subAck = g_mqtt.subscribe(g_topicStatusAck, 1);
        Serial.print(F("[MQTT] Connected -- cmd/# sub: "));
        Serial.print(subCmd ? F("OK") : F("FAIL"));
        Serial.print(F("  ack sub: "));
        Serial.println(subAck ? F("OK") : F("FAIL"));
    } else {
        g_mqttConnected = false; g_relayListenerReady = false;
        Serial.print(F("[MQTT] Connect FAILED rc=")); Serial.println(g_mqtt.state());
    }
    return ok;
}

void mqttInit()
{
    if (!g_wifiConnected) return;
    mqttBuildTopics();
    g_mqttTlsClient.setInsecure();
    g_mqtt.setServer(g_mqttServer->host, g_mqttServer->port);
    g_mqtt.setCallback(mqttCallback);
    g_mqtt.setBufferSize(512);
    mqttConnect();
}

void mqttLoop()
{
    if (!g_wifiConnected) return;
    if (!g_mqtt.connected()) {
        g_mqttConnected = false; g_relayListenerReady = false;
        unsigned long now = millis();
        if ((now - g_lastMqttRetryMs) >= MQTT_RECONNECT_MS)
            { g_lastMqttRetryMs = now; mqttConnect(); }
    } else g_mqttConnected = true;
    g_mqtt.loop();
}

void mqttPublishStatus()
{
    g_statusSeq++;

    if ((g_statusSeq % SEQ_NVS_SAVE_EVERY) == 0) {
        prefs.begin(SEQ_PREFS_NS, false);
        prefs.putULong(SEQ_PREFS_KEY, (unsigned long)g_statusSeq);
        prefs.end();
    }

    char pingId[36];
    snprintf(pingId, sizeof(pingId), "sp_%s_%lu", g_uuid, (unsigned long)g_statusSeq);
    strncpy(g_pendingPingId, pingId, sizeof(g_pendingPingId) - 1);
    g_pendingPingSentUs = (uint64_t)esp_timer_get_time();
    g_pendingPingActive = true;
    g_srvrAckCheckMs    = millis();

    char sensor[192]; buildSensorJson(sensor, sizeof(sensor));
    char timeStr[24];  getTimeString(timeStr, sizeof(timeStr));
    char payload[640]; int pos = 0; int rem = (int)sizeof(payload);
    pos += snprintf(payload+pos, rem-pos, "{");
    pos += snprintf(payload+pos, rem-pos, "\"uuid\":\"%s\",", g_uuid);
    pos += snprintf(payload+pos, rem-pos, "\"type\":\"status\",");
    pos += snprintf(payload+pos, rem-pos, "\"device_id\":\"%s\",", g_uuid);
    pos += snprintf(payload+pos, rem-pos, "\"status_seq\":%lu,", (unsigned long)g_statusSeq);
    pos += snprintf(payload+pos, rem-pos, "\"status_ping_id\":\"%s\",", pingId);
    pos += snprintf(payload+pos, rem-pos, "\"relay_listener_ready\":%s,", g_relayListenerReady ? "true" : "false");
    pos += snprintf(payload+pos, rem-pos, "\"events\":%lu,", (unsigned long)g_eventCount);
    pos += snprintf(payload+pos, rem-pos, "\"total_s\":%lu,", (unsigned long)g_totalSec);
    pos += snprintf(payload+pos, rem-pos, "\"time\":\"%s\",", timeStr);
    pos += snprintf(payload+pos, rem-pos, "\"rssi\":%d,", WiFi.RSSI());
    pos += snprintf(payload+pos, rem-pos, "%s,", sensor);
    pos += snprintf(payload+pos, rem-pos, "\"ip\":\"%s\"", WiFi.localIP().toString().c_str());
    if (g_lastAckPingId[0] != '\0') {
        uint32_t ageSec = (uint32_t)((millis() - g_lastAckReceivedMs) / 1000UL);
        pos += snprintf(payload+pos, rem-pos, ",\"last_server_ack_ping_id\":\"%s\"", g_lastAckPingId);
        pos += snprintf(payload+pos, rem-pos, ",\"last_server_ack_rtt_ms\":%lu", (unsigned long)g_lastAckRttMs);
        pos += snprintf(payload+pos, rem-pos, ",\"last_server_ack_age_sec\":%lu", (unsigned long)ageSec);
    }
    if (pos < rem-2) { payload[pos++] = '}'; payload[pos] = '\0'; }
    mqttPublish(g_topicStatus, payload);
}

void mqttPublishHeartbeat()
{
    char timeStr[24]; getTimeString(timeStr, sizeof(timeStr));
    char payload[200];
    snprintf(payload, sizeof(payload),
        "{\"uuid\":\"%s\",\"type\":\"heartbeat\",\"events\":%lu,\"total_s\":%lu,"
        "\"rssi\":%d,\"time\":\"%s\"}",
        g_uuid,
        (unsigned long)g_eventCount,
        (unsigned long)g_totalSec,
        g_wifiConnected ? WiFi.RSSI() : 0,
        timeStr);
    mqttPublish(g_topicHeartbeat, payload);
}

static void mqttDiagDump()
{
    uint32_t ackAgeSec = 0;
    if (g_lastAckPingId[0] != '\0')
        ackAgeSec = (uint32_t)((millis() - g_lastAckReceivedMs) / 1000UL);
    Serial.println(F(""));
    Serial.println(F("======== ARGUS MQTT CONFIG ========="));
    Serial.print(F("[Config] MQTT server       : ")); Serial.println(g_mqttServer->name);
    Serial.print(F("[Config] MQTT broker       : ")); Serial.println(g_mqttServer->host);
    Serial.print(F("[Config] MQTT port         : ")); Serial.println(g_mqttServer->port);
    Serial.print(F("[Config] MQTT user         : ")); Serial.println(g_mqttServer->user);
    Serial.print(F("[Config] MQTT library      : ")); Serial.println(F("PubSubClient + WiFiClientSecure"));
    Serial.print(F("[Config] MQTT status       : ")); Serial.println(g_mqttConnected ? F("connected") : F("disconnected"));
    Serial.print(F("[Config] MQTT last pub     : "));
    if (g_lastMqttTime[0] != '\0' && strcmp(g_lastMqttTime, "never") != 0)
        { Serial.print(g_lastMqttOk ? F("OK at ") : F("FAILED at ")); Serial.println(g_lastMqttTime); }
    else Serial.println(F("never"));
    Serial.print(F("[Config] Status topic      : ")); Serial.println(g_topicStatus);
    Serial.print(F("[Config] Status/ack topic  : ")); Serial.println(g_topicStatusAck);
    Serial.print(F("[Config] Heartbeat topic   : ")); Serial.println(g_topicHeartbeat);
    Serial.print(F("[Config] LWT topic         : ")); Serial.println(g_topicLwt);
    Serial.print(F("[Config] Cmd sub topic     : ")); Serial.println(g_topicCmdWild);
    Serial.print(F("[Config] Relay lstnr ready : ")); Serial.println(g_relayListenerReady ? F("YES") : F("NO"));
    Serial.print(F("[Config] Status seq        : ")); Serial.println((unsigned long)g_statusSeq);
    Serial.print(F("[Config] ACK miss count    : ")); Serial.print(g_srvrAckMissCount);
    Serial.print(F(" of ")); Serial.println(SRVR_ACK_MISS_MAX);
    if (g_lastAckPingId[0] != '\0') {
        Serial.print(F("[Config] Last ACK          : RTT "));
        Serial.print(g_lastAckRttMs); Serial.print(F(" ms, "));
        Serial.print(ackAgeSec); Serial.print(F("s ago, ping_id="));
        Serial.println(g_lastAckPingId);
    }
    Serial.println(F("====================================="));
    Serial.println(F(""));
}

// ===========================================================================
//  Web server
// ===========================================================================

static void epochToStr(uint32_t epoch, char *buf, uint8_t bufLen)
{
    if (epoch == 0) { snprintf(buf, bufLen, "no timestamp"); return; }
    time_t t = (time_t)epoch; struct tm *ti = localtime(&t);
    strftime(buf, bufLen, "%Y-%m-%d %H:%M:%S", ti);
}

void handleWebRoot()
{
    char totBuf[24], durBuf[24], timeStr[24], uptimeBuf[24], tmp[640];
    formatDuration(g_totalSec,                    totBuf,    sizeof(totBuf));
    formatDuration(g_lastDurationSec,             durBuf,    sizeof(durBuf));
    getTimeString(timeStr, sizeof(timeStr));
    formatDuration((uint32_t)(millis() / 1000UL), uptimeBuf, sizeof(uptimeBuf));

    server.setContentLength(CONTENT_LENGTH_UNKNOWN);
    server.send(200, F("text/html"), F(""));

    server.sendContent(F(
        "<!DOCTYPE html><html><head>"
        "<meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<meta http-equiv='refresh' content='10'><title>ARGUS</title>"
        "<style>*{box-sizing:border-box;margin:0;padding:0}"
        "body{font-family:Arial,sans-serif;background:#1a1a2e;color:#eee;padding:20px}"
        "h1{color:#e94560;margin-bottom:4px;font-size:1.5rem}"
        "p.sub{color:#aaa;font-size:0.82rem;margin-bottom:24px}"
        ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px;margin-bottom:24px}"
        ".card{background:#16213e;border:1px solid #0f3460;border-radius:10px;padding:18px}"
        ".card .label{font-size:0.75rem;color:#aaa;text-transform:uppercase;letter-spacing:.05em;margin-bottom:6px}"
        ".card .value{font-size:1.5rem;font-weight:bold;color:#e94560}"
        ".card .sub{font-size:0.78rem;color:#888;margin-top:4px}"
        "table{width:100%;border-collapse:collapse;font-size:0.82rem}"
        "th{background:#0f3460;padding:8px 10px;text-align:left;color:#aaa;font-weight:normal}"
        "td{padding:7px 10px;border-bottom:1px solid #0f3460}"
        "tr:last-child td{border-bottom:none}"
        ".section{background:#16213e;border:1px solid #0f3460;border-radius:10px;padding:18px;margin-bottom:16px}"
        ".section h2{font-size:0.95rem;color:#aaa;margin-bottom:14px;font-weight:normal}"
        "a.btn{display:inline-block;padding:8px 18px;background:#e94560;color:#fff;"
        "border-radius:6px;text-decoration:none;font-size:0.85rem;margin-top:12px}"
        "a.btn:hover{background:#c0392b}"
        ".on{color:#2ecc71;font-weight:bold} .off{color:#555}"
        ".ok{color:#2ecc71} .warn{color:#e67e22}"
        "</style></head><body>"));

    snprintf(tmp, sizeof(tmp),
        "<h1>&#x23F1; ARGUS</h1>"
        "<p class='sub'>Auto-refreshes every 10 s &nbsp;|&nbsp; %s</p>"
        "<div class='grid'>", timeStr);
    server.sendContent(tmp);

    snprintf(tmp, sizeof(tmp),
        "<div class='card'><div class='label'>Total Events</div><div class='value'>%lu</div></div>"
        "<div class='card'><div class='label'>Total Duration</div><div class='value'>%s</div></div>",
        (unsigned long)g_eventCount, totBuf);
    server.sendContent(tmp);

    snprintf(tmp, sizeof(tmp),
        "<div class='card'><div class='label'>Last Event Duration</div><div class='value'>%s"
        "</div><div class='sub'>at %s</div></div>",
        (g_lastDurationSec > 0) ? durBuf : "--", g_lastEventTime);
    server.sendContent(tmp);

    snprintf(tmp, sizeof(tmp),
        "<div class='card'><div class='label'>EEPROM Records</div><div class='value'>%u"
        "</div><div class='sub'>of %u max</div></div>",
        g_eepromRecordCount, (unsigned)MAX_RECORDS);
    server.sendContent(tmp);

    snprintf(tmp, sizeof(tmp),
        "<div class='card'><div class='label'>Relay (RY1)</div><div class='value'>%s</div></div>"
        "<div class='card'><div class='label'>Data Logger</div><div class='value'>%s"
        "</div><div class='sub'>%lu KB / 1000 KB &nbsp; every %lus</div></div></div>",
        (digitalRead(DO1_PIN) == HIGH) ? "<span class='on'>ON</span>" : "<span class='off'>OFF</span>",
        g_datalogEnabled ? "<span class='on'>ON</span>" : "<span class='off'>OFF</span>",
        (unsigned long)(g_datalogBytes / 1024UL), (unsigned long)g_datalogIntervalSec);
    server.sendContent(tmp);

    server.sendContent(F("<div class='section'><h2>System</h2><table>"));
    snprintf(tmp, sizeof(tmp), "<tr><th>UUID</th><td>%s</td></tr>", g_uuid);
    server.sendContent(tmp);
    snprintf(tmp, sizeof(tmp), "<tr><th>Firmware</th><td>%s %s</td></tr>", FW_VERSION, FW_REVISION);
    server.sendContent(tmp);
    snprintf(tmp, sizeof(tmp), "<tr><th>Op Mode</th><td>%s</td></tr>",
             g_opMode == OPMODE_BRIDGE ? "BRIDGE" : "ENDPOINT");
    server.sendContent(tmp);
    snprintf(tmp, sizeof(tmp), "<tr><th>WiFi SSID</th><td>%s</td></tr>",
             g_wifiConnected ? WiFi.SSID().c_str() : "not connected");
    server.sendContent(tmp);
    snprintf(tmp, sizeof(tmp), "<tr><th>IP Address</th><td>%s</td></tr>",
             g_wifiConnected ? WiFi.localIP().toString().c_str() : "--");
    server.sendContent(tmp);
    snprintf(tmp, sizeof(tmp),
        "<tr><th>NTP</th><td class='%s'>%s</td></tr>"
        "<tr><th>MQTT</th><td class='%s'>%s (%s)</td></tr>"
        "<tr><th>Server Path (SRVR)</th><td class='%s'>%s</td></tr>"
        "<tr><th>OLED SSD1306</th><td class='%s'>%s</td></tr>"
        "<tr><th>OLED SSD1309</th><td class='%s'>%s</td></tr>"
        "<tr><th>LittleFS</th><td class='%s'>%s</td></tr>",
        g_ntpSynced     ? "ok" : "warn", g_ntpSynced     ? "synced"    : "not synced",
        g_mqttConnected ? "ok" : "warn", g_mqttConnected ? "connected" : "disconnected", g_mqttServer->name,
        g_srvrPathOk    ? "ok" : "warn", g_srvrPathOk    ? "UP"        : "DOWN",
        g_oledSsd1306Ok ? "ok" : "warn", g_oledSsd1306Ok ? "OK"        : "not found",
        g_oledSsd1309Ok ? "ok" : "warn", g_oledSsd1309Ok ? "OK"        : "not found",
        g_littleFsOk    ? "ok" : "warn", g_littleFsOk    ? "OK"        : "FAILED");
    server.sendContent(tmp);
    snprintf(tmp, sizeof(tmp),
        "<tr><th>DLOG File Size</th><td>%lu bytes</td></tr>"
        "<tr><th>DLOG Interval</th><td>%lu s</td></tr>"
        "<tr><th>DCN Address</th><td>%u</td></tr>"
        "<tr><th>Uptime</th><td>%s</td></tr>"
        "</table></div>",
        (unsigned long)g_datalogBytes, (unsigned long)g_datalogIntervalSec,
        (unsigned)g_dcnAddr, uptimeBuf);
    server.sendContent(tmp);

    server.sendContent(F("<div class='section'><h2>Recent Events (last 10)</h2>"));
    if (!g_eepromOk || g_eepromRecordCount == 0) {
        server.sendContent(F("<p style='color:#888;font-size:0.85rem'>No records yet.</p>"));
    } else {
        server.sendContent(F("<table><tr><th>#</th><th>Event</th><th>Time</th><th>Duration</th><th>Total</th></tr>"));
        uint16_t count = min((uint16_t)10, g_eepromRecordCount);
        uint16_t start = g_eepromRecordCount - count;
        for (uint16_t i = 0; i < count; i++) {
            uint32_t epoch, eventNum, durationSec, totalSec;
            if (!eepromReadRecord(start+i, epoch, eventNum, durationSec, totalSec)) continue;
            char tsBuf[24], d2[24], t2[24];
            epochToStr(epoch, tsBuf, sizeof(tsBuf));
            formatDuration(durationSec, d2, sizeof(d2));
            formatDuration(totalSec,    t2, sizeof(t2));
            snprintf(tmp, sizeof(tmp),
                "<tr><td>%u</td><td>%lu</td><td>%s</td><td>%s</td><td>%s</td></tr>",
                (unsigned)(start+i+1), (unsigned long)eventNum, tsBuf, d2, t2);
            server.sendContent(tmp);
        }
        server.sendContent(F("</table>"));
    }
    server.sendContent(F(
        "<a class='btn' href='/log'>Full log (JSON)</a>"
        "&nbsp;<a class='btn' href='/dlog'>Download CSV</a>"
        "&nbsp;<a class='btn' href='/reset' onclick=\"return confirm('Clear all counters and log?')\">Reset Counters</a>"
        "</div></body></html>"));
    server.sendContent(F(""));
}

void handleWebDlog()
{
    datalogFlushBuffer();
    if (!g_littleFsOk || !LittleFS.exists(DLOG_FILE)) {
        server.send(404, F("text/plain"), F("No log file found"));
        return;
    }
    File f = LittleFS.open(DLOG_FILE, "r");
    if (!f) { server.send(500, F("text/plain"), F("Cannot open log file")); return; }
    server.sendHeader(F("Content-Disposition"), F("attachment; filename=\"datalog.csv\""));
    server.setContentLength(f.size());
    server.send(200, F("text/csv"), F(""));
    char buf[256];
    while (f.available()) {
        int n = f.readBytes(buf, sizeof(buf));
        if (n > 0) server.sendContent(buf, n);
    }
    f.close();
    server.sendContent(F(""));
}

void handleWebLog()
{
    uint16_t count = min((uint16_t)20, g_eepromRecordCount);
    uint16_t start = (g_eepromRecordCount > count) ? (g_eepromRecordCount - count) : 0;
    char tmp[160];
    server.setContentLength(CONTENT_LENGTH_UNKNOWN);
    server.send(200, F("application/json"), F(""));
    snprintf(tmp, sizeof(tmp), "{\"total_records\":%u,\"records\":[", g_eepromRecordCount);
    server.sendContent(tmp);
    bool first = true;
    for (uint16_t i = 0; i < count; i++) {
        uint32_t epoch, eventNum, durationSec, totalSec;
        if (!eepromReadRecord(start+i, epoch, eventNum, durationSec, totalSec)) continue;
        char tsBuf[24]; epochToStr(epoch, tsBuf, sizeof(tsBuf));
        snprintf(tmp, sizeof(tmp),
            "%s{\"seq\":%u,\"event\":%lu,\"time\":\"%s\",\"duration_s\":%lu,\"total_s\":%lu}",
            first ? "" : ",",
            (unsigned)(start+i+1), (unsigned long)eventNum, tsBuf,
            (unsigned long)durationSec, (unsigned long)totalSec);
        server.sendContent(tmp);
        first = false;
    }
    server.sendContent(F("]}"));
    server.sendContent(F(""));
}

void handleWebReset()
{
    onResetAsserted();
    server.sendHeader(F("Location"), F("/"), true);
    server.send(302, F("text/plain"), F(""));
}

void webInit()
{
    if (!g_wifiConnected) return;
    server.on(F("/"),      HTTP_GET, handleWebRoot);
    server.on(F("/log"),   HTTP_GET, handleWebLog);
    server.on(F("/reset"), HTTP_GET, handleWebReset);
    server.on(F("/dlog"),  HTTP_GET, handleWebDlog);
    server.begin();
    Serial.print(F("[Web] Server started at http://")); Serial.println(WiFi.localIP());
}

// ===========================================================================
//  LCD
// ===========================================================================

static char g_lcdLine0[LCD_COLS+1] = "";
static char g_lcdLine1[LCD_COLS+1] = "";

void lcdPrint(const char *line0, const char *line1)
{
    char buf0[LCD_COLS+1], buf1[LCD_COLS+1];
    snprintf(buf0, sizeof(buf0), "%-16s", line0);
    snprintf(buf1, sizeof(buf1), "%-16s", line1);
    bool changed0 = (strncmp(buf0, g_lcdLine0, LCD_COLS) != 0);
    bool changed1 = (strncmp(buf1, g_lcdLine1, LCD_COLS) != 0);
    if (!changed0 && !changed1) return;
    if (changed0) { lcd.setCursor(0,0); lcd.print(buf0); strncpy(g_lcdLine0, buf0, LCD_COLS); g_lcdLine0[LCD_COLS]='\0'; }
    if (changed1) { lcd.setCursor(0,1); lcd.print(buf1); strncpy(g_lcdLine1, buf1, LCD_COLS); g_lcdLine1[LCD_COLS]='\0'; }
}

void lcdUpdate()
{
    char line0[LCD_COLS+1], line1[LCD_COLS+1], durBuf[16];
    uint32_t displaySec = g_totalSec;
    if (g_switchClosed) {
        uint64_t elapsed = (uint64_t)esp_timer_get_time() - g_switchClosedAt;
        displaySec += (uint32_t)(elapsed / 1000000ULL);
    }
    formatDuration(displaySec, durBuf, sizeof(durBuf));
    if (g_oledPage == 0) {
        snprintf(line0, sizeof(line0), "Events:%-9lu", (unsigned long)g_eventCount);
        snprintf(line1, sizeof(line1), "Time: %-10s", durBuf);
    } else {
        snprintf(line0, sizeof(line0), "Keyups:%-9lu", (unsigned long)g_eventCount);
        snprintf(line1, sizeof(line1), "Time: %-10s", durBuf);
    }
    lcdPrint(line0, line1);
}

// ---------------------------------------------------------------------------
//  lcdBridgeUpdate -- Rev 90
//  Bridge mode LCD: line 0 = "Bridge Mode", line 1 = "CH:n  DCN:XXX"
//  where XXX flashes the source tag for BRIDGE_TRAFFIC_MS then returns to "--"
// ---------------------------------------------------------------------------
void lcdBridgeUpdate()
{
    char line0[LCD_COLS+1];
    char line1[LCD_COLS+1];
    char trafficTag[4];

    if ((millis() - g_dcnTrafficMs) < BRIDGE_TRAFFIC_MS) {
        strncpy(trafficTag, g_dcnTrafficSrc, sizeof(trafficTag));
    } else {
        strncpy(trafficTag, "--", sizeof(trafficTag));
    }

    snprintf(line0, sizeof(line0), "Bridge Mode");
    snprintf(line1, sizeof(line1), "CH:%-2u  DCN:%-3s", g_bridgeChannel, trafficTag);
    lcdPrint(line0, line1);
}

void lcdInit()
{
    lcd.init(); lcd.backlight(); lcd.clear();
    char bootMsg[LCD_COLS+1];
    snprintf(bootMsg, sizeof(bootMsg), "%-16s", FW_VERSION " booting..");
    lcd.setCursor(0,0); lcd.print("ARGUS           ");
    lcd.setCursor(0,1); lcd.print(bootMsg);
    strncpy(g_lcdLine0, "ARGUS           ", LCD_COLS); g_lcdLine0[LCD_COLS]='\0';
    strncpy(g_lcdLine1, bootMsg,            LCD_COLS); g_lcdLine1[LCD_COLS]='\0';
    Serial.println(F("[LCD] OK"));
}

// ===========================================================================
//  OTA
// ===========================================================================

void otaInit()
{
    if (!g_wifiConnected) return;
    ArduinoOTA.setHostname(OTA_HOSTNAME);
    ArduinoOTA.setPassword(OTA_PASSWORD);
    ArduinoOTA.onStart([]()  { Serial.println(F("[OTA] Starting...")); });
    ArduinoOTA.onEnd([]()    { Serial.println(F("\n[OTA] Done")); });
    ArduinoOTA.onProgress([](unsigned int p, unsigned int t) { Serial.printf("[OTA] %u%%\r", p*100/t); });
    ArduinoOTA.onError([](ota_error_t e) { Serial.print(F("[OTA] Error: ")); Serial.println((int)e); });
    ArduinoOTA.begin();
    Serial.print(F("[OTA] Ready -- ")); Serial.println(F(OTA_HOSTNAME));
}

// ===========================================================================
//  WiFi -- AP provisioning page
// ===========================================================================

static const char AP_PAGE_HTML[] PROGMEM = R"rawhtml(
<!DOCTYPE html><html><head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
  <title>ARGUS -- WiFi Setup</title>
  <style>
    *{box-sizing:border-box;margin:0;padding:0}
    body{font-family:Arial,sans-serif;background:#1a1a2e;color:#eee;
         display:flex;justify-content:center;align-items:center;min-height:100vh}
    .card{background:#16213e;border:1px solid #0f3460;border-radius:12px;
          padding:32px 36px;width:100%;max-width:380px}
    h1{font-size:1.4rem;color:#e94560;margin-bottom:6px}
    p.sub{font-size:.85rem;color:#aaa;margin-bottom:16px;line-height:1.5}
    .uuid-box{background:#0f3460;border:1px solid #1a5276;border-radius:6px;
              padding:10px 14px;margin-bottom:20px}
    .uuid-label{font-size:.72rem;color:#aaa;text-transform:uppercase;letter-spacing:.06em;margin-bottom:4px}
    .uuid-value{font-size:1rem;font-weight:bold;color:#e94560;letter-spacing:.08em;word-break:break-all}
    label{display:block;font-size:.82rem;color:#bbb;margin-bottom:6px}
    input[type=text],input[type=password]{width:100%;padding:10px 12px;
          margin-bottom:20px;background:#0f3460;border:1px solid #1a5276;
          border-radius:6px;color:#eee;font-size:1rem}
    select{width:100%;padding:10px 12px;margin-bottom:20px;background:#0f3460;
           border:1px solid #1a5276;border-radius:6px;color:#eee;font-size:1rem}
    button{width:100%;padding:13px;background:#e94560;color:#fff;border:none;
           border-radius:6px;font-size:1rem;cursor:pointer}
    button:hover{background:#c0392b}
    .msg{margin-top:20px;padding:12px 14px;border-radius:6px;font-size:.9rem}
    .ok{background:#1e8449} .err{background:#922b21}
  </style>
</head><body><div class="card">
  <h1>&#x1F4F6; ARGUS WiFi Setup</h1>
  <p class="sub">Enter your router WiFi credentials.<br>The device will save them and reboot.<br>
  To change only the MQTT server, leave the WiFi boxes blank.</p>
  <div class="uuid-box">
    <div class="uuid-label">Device UUID</div>
    <div class="uuid-value">%UUID%</div>
  </div>
  <form method="POST" action="/save">
    <label for="ssid">Router SSID</label>
    <input type="text" id="ssid" name="ssid" placeholder="MyHomeNetwork" maxlength="63">
    <label for="pass">Password</label>
    <input type="password" id="pass" name="pass" placeholder="WiFi password" maxlength="63">
    <label for="mqtt">MQTT server</label>
    <select id="mqtt" name="mqtt">
      <option value="1" %MQ1%>SRS server (standard)</option>
      <option value="2" %MQ2%>HiveMQ (older server)</option>
    </select>
    <button type="submit">Save &amp; Reboot</button>
  </form>
  %MSG%
</div></body></html>
)rawhtml";

static void apSendPage(int code, const __FlashStringHelper *msg)
{
    String page = FPSTR(AP_PAGE_HTML);
    page.replace(F("%UUID%"), String(g_uuid));
    page.replace(F("%MQ1%"),  g_mqttServer->id == MQTT_SRV_SRS    ? F("selected") : F(""));
    page.replace(F("%MQ2%"),  g_mqttServer->id == MQTT_SRV_HIVEMQ ? F("selected") : F(""));
    page.replace(F("%MSG%"),  msg);
    server.send(code, F("text/html"), page);
}

void handleApRoot()
{
    apSendPage(200, F(""));
}

void handleApSave()
{
    String ssid = server.arg(F("ssid")); ssid.trim();
    String pass = server.arg(F("pass"));
    const MqttServer *srv = mqttServerFind((uint8_t)server.arg(F("mqtt")).toInt());

    prefs.begin(PREFS_NAMESPACE, true);
    bool haveWifi = prefs.getString(PREFS_KEY_SSID, "").length() > 0;
    prefs.end();

    // A blank SSID keeps the saved WiFi -- but only if there is one, and not
    // when a password was typed without its SSID.
    if (ssid.length() == 0 && (!haveWifi || pass.length() > 0)) {
        apSendPage(400, F("<div class='msg err'>SSID cannot be empty.</div>"));
        return;
    }
    if (ssid.length() > 0) {
        prefs.begin(PREFS_NAMESPACE, false);
        prefs.putString(PREFS_KEY_SSID, ssid); prefs.putString(PREFS_KEY_PASS, pass);
        prefs.end();
    }
    if (srv) { mqttServerSave(srv->id); g_mqttServer = srv; }
    apSendPage(200, F("<div class='msg ok'>&#10003; Saved! Rebooting&hellip;</div>"));
    delay(2000); ESP.restart();
}

void handleApNotFound()
{
    server.sendHeader(F("Location"), F("/"), true);
    server.send(302, F("text/plain"), F(""));
}

void runApMode()
{
    esp_task_wdt_deinit();
    char apSsid[32] = "";
    wifiRadioResetForAP(apSsid, sizeof(apSsid));
    if (g_oledOk) {
        oled.clearDisplay(); oled.setTextColor(SSD1306_WHITE); oled.setTextSize(1);
        oledPrintCentred("WIFI SETUP", 0, BANNER_Y, OLED_W, 1);
        oled.drawLine(1, DIV_Y1, OLED_W-2, DIV_Y1, SSD1306_WHITE);
        oled.setCursor(0,15); oled.print(F("SSID:")); oled.print(apSsid);
        oled.setCursor(0,25); oled.print(F("PW:   12345"));
        oled.setCursor(0,35); oled.print(F("IP:   192.168.4.1"));
        oled.setCursor(0,47); oled.print(F("UUID:")); oled.setCursor(30,47); oled.print(g_uuid);
        oled.display();
    }
    server.on(F("/"),     HTTP_GET,  handleApRoot);
    server.on(F("/save"), HTTP_POST, handleApSave);
    server.onNotFound(handleApNotFound);
    server.begin();
    Serial.print(F("[AP] Waiting for config (timeout ")); Serial.print(AP_MODE_TIMEOUT_MS/60000); Serial.println(F(" min)..."));
    unsigned long apStartMs = millis();
    while (true) {
        server.handleClient();
        vTaskDelay(1);
        if ((millis() - apStartMs) >= AP_MODE_TIMEOUT_MS) {
            Serial.println(F("[AP] Timeout -- rebooting"));
            ESP.restart();
        }
    }
}

void wifiInit()
{
    bool gpioMode = (digitalRead(MODE_PIN) == LOW);
    if (gpioMode) {
        if (!g_oledOk) {
            Wire.begin(SDA_PIN, SCL_PIN);
            Wire.setClock(400000);
            lcdInit();
            oledInit();
        }
        runApMode();
    }
    connectToRouter();
}

// ---------------------------------------------------------------------------
//  connectToRouter -- Rev 90: WiFi.mode(WIFI_STA) called unconditionally
//  before credentials check so the radio is always ready for esp_now_init().
// ---------------------------------------------------------------------------
void connectToRouter()
{
    WiFi.mode(WIFI_STA);   // radio must be in STA mode before esp_now_init()
    prefs.begin(PREFS_NAMESPACE, true);
    String ssid = prefs.getString(PREFS_KEY_SSID, "");
    String pass = prefs.getString(PREFS_KEY_PASS, "");
    prefs.end();
    if (ssid.length() == 0) {
        Serial.println(F("[WiFi] No credentials -- hold GPIO41 at boot to configure."));
        return;   // g_wifiConnected stays false; WiFi radio is initialised in STA mode
    }
    Serial.print(F("[WiFi] Connecting to: ")); Serial.println(ssid);
    WiFi.begin(ssid.c_str(), pass.c_str());
    unsigned long startMs = millis();
    while (WiFi.status() != WL_CONNECTED) {
        if ((millis()-startMs) >= WIFI_CONNECT_TIMEOUT_MS) { Serial.println(F("\n[WiFi] FAILED")); return; }
        delay(250); Serial.print('.');
    }
    g_wifiConnected = true;
    g_wifiWasLost   = false;
    Serial.println(F("")); Serial.print(F("[WiFi] IP: ")); Serial.println(WiFi.localIP());
}

// ===========================================================================
//  factoryInit
// ===========================================================================
static void factoryInit()
{
    prefs.begin(PREFS_NAMESPACE, false); prefs.remove(PREFS_KEY_SSID); prefs.remove(PREFS_KEY_PASS); prefs.end();
    prefs.begin(DCN_ADDR_PREFS_NS, false); prefs.putUChar(DCN_ADDR_PREFS_KEY, DCN_ADDR_UNSET); prefs.end();
    g_dcnAddr = DCN_DEFAULT_ADDR;
    prefs.begin(CTR_PREFS_NS, false); prefs.putULong(CTR_PREFS_COUNT, 0UL); prefs.putULong(CTR_PREFS_TOTAL_SEC, 0UL); prefs.end();
    g_eventCount = 0; g_totalSec = 0; g_lastDurationSec = 0;
    prefs.begin(RELAY_PREFS_NS, false); prefs.putUChar(RELAY_PREFS_KEY, 0); prefs.end();
    digitalWrite(DO1_PIN, LOW);
    prefs.begin(DLOG_PREFS_NS, false);
    prefs.putBool(DLOG_PREFS_EN, false);
    prefs.putULong(DLOG_PREFS_INTERVAL, (unsigned long)DLOG_DEFAULT_SEC);
    prefs.end();
    g_datalogEnabled = false; g_datalogIntervalSec = DLOG_DEFAULT_SEC;
    datalogClear();
    prefs.begin(MQTT_PREFS_NS, false); prefs.remove(MQTT_PREFS_SERVER); prefs.end();   // back to the default server
    g_statusSeq = 0;
    prefs.begin(SEQ_PREFS_NS, false); prefs.putULong(SEQ_PREFS_KEY, 0UL); prefs.end();
    // Note: OPMODE and BRIDGECH are NOT reset by factory init -- deliberate.
    // Use OPMODE,ENDPOINT explicitly to switch modes.
    eepromClear();
    Serial.println(F("[INIT] Factory reset complete"));
}

// ===========================================================================
//  Serial / DCN command processing
// ===========================================================================

static void executeDlogCommand(const char *cmd)
{
    const char *arg = (cmd[4] == ',') ? cmd + 5 : "";

        if (arg[0] == '\0') {
            char resp[96];
            snprintf(resp, sizeof(resp),
                     "/%02d%02d:DLOG,DL1,%s,%s,%lus,%lukB:XX",
                     g_dcnAddr, g_dcnLastFrom, g_uuid,
                     g_datalogEnabled ? "ON" : "OFF",
                     (unsigned long)g_datalogIntervalSec,
                     (unsigned long)(g_datalogBytes / 1024UL));
            dcnRespond(resp);
            Serial.print(F("[DLOG] Enabled: "));    Serial.println(g_datalogEnabled ? F("YES") : F("NO"));
            Serial.print(F("[DLOG] Interval: "));   Serial.print(g_datalogIntervalSec); Serial.println(F(" s"));
            Serial.print(F("[DLOG] File size: "));  Serial.print(g_datalogBytes); Serial.println(F(" bytes"));
            Serial.print(F("[DLOG] Buf rows: "));   Serial.print(g_dlogBufCount); Serial.print(F(" / ")); Serial.println(DLOG_BUFFER_ROWS);
            Serial.print(F("[DLOG] LittleFS: "));   Serial.println(g_littleFsOk ? F("OK") : F("FAILED"));
            return;
        }
        if (strcmp(arg, "ON") == 0) {
            if (!g_littleFsOk) {
                Serial.println(F("[DLOG] Cannot enable -- LittleFS not available"));
                char resp[56];
                snprintf(resp, sizeof(resp), "/%02d%02d:DLOG,DL1,%s,ERR_FS:XX",
                         g_dcnAddr, g_dcnLastFrom, g_uuid);
                dcnRespond(resp); return;
            }
            g_datalogEnabled = true; datalogSavePrefs(); g_datalogLastMs = millis();
            Serial.println(F("[DLOG] Logging ENABLED -- saved to NVS"));
            char resp[56];
            snprintf(resp, sizeof(resp), "/%02d%02d:DLOG,DL1,%s,ON:XX",
                     g_dcnAddr, g_dcnLastFrom, g_uuid);
            dcnRespond(resp); return;
        }
        if (strcmp(arg, "OFF") == 0) {
            g_datalogEnabled = false; datalogSavePrefs();
            datalogFlushBuffer();
            Serial.println(F("[DLOG] Logging DISABLED -- buffer flushed, saved to NVS"));
            char resp[56];
            snprintf(resp, sizeof(resp), "/%02d%02d:DLOG,DL1,%s,OFF:XX",
                     g_dcnAddr, g_dcnLastFrom, g_uuid);
            dcnRespond(resp); return;
        }
        if (strcmp(arg, "CLEAR") == 0) {
            datalogClear();
            char resp[56];
            snprintf(resp, sizeof(resp), "/%02d%02d:DLOG,DL1,%s,CLEARED:XX",
                     g_dcnAddr, g_dcnLastFrom, g_uuid);
            dcnRespond(resp); return;
        }
        if (strncmp(arg, "DUMP", 4) == 0) {
            const char *portArg = (arg[4] == ',') ? arg + 5 : "USB";
            bool toUsb = true, toDcn = false;
            if (strcmp(portArg, "DCN") == 0)  { toUsb = false; toDcn = true; }
            if (strcmp(portArg, "BOTH") == 0) { toUsb = true;  toDcn = true; }
            char resp[56];
            snprintf(resp, sizeof(resp), "/%02d%02d:DLOG,DL1,%s,DUMP_START:XX",
                     g_dcnAddr, g_dcnLastFrom, g_uuid);
            dcnRespond(resp);
            datalogDump(toUsb, toDcn);
            snprintf(resp, sizeof(resp), "/%02d%02d:DLOG,DL1,%s,DUMP_END:XX",
                     g_dcnAddr, g_dcnLastFrom, g_uuid);
            dcnRespond(resp); return;
        }
        if (strncmp(arg, "INTERVAL,", 9) == 0) {
            int n = atoi(arg + 9); if (n < 1) n = 1;
            g_datalogIntervalSec = (uint32_t)n; datalogSavePrefs();
            Serial.print(F("[DLOG] Interval set to ")); Serial.print(n); Serial.println(F(" s -- saved to NVS"));
            char resp[64];
            snprintf(resp, sizeof(resp), "/%02d%02d:DLOG,DL1,%s,INTERVAL,%d:XX",
                     g_dcnAddr, g_dcnLastFrom, g_uuid, n);
            dcnRespond(resp); return;
        }
        Serial.print(F("[DLOG] Unknown sub-command: ")); Serial.println(arg);
        char resp[64];
        snprintf(resp, sizeof(resp), "/%02d%02d:DLOG,DL1,%s,ERR_CMD:XX",
                 g_dcnAddr, g_dcnLastFrom, g_uuid);
        dcnRespond(resp); return;
}

// ---------------------------------------------------------------------------
//  executeMqttCommand -- Rev 104:  MQTT | MQTT,<name or number>
// ---------------------------------------------------------------------------
static void executeMqttCommand(const char *cmd)
{
    const char *arg = (cmd[4] == ',') ? cmd + 5 : "";
    char resp[96];

    if (arg[0] == '\0') {
        snprintf(resp, sizeof(resp), "/%02d%02d:MQTT,DL1,%s,%s,%s:XX",
                 g_dcnAddr, g_dcnLastFrom, g_uuid, g_mqttServer->name,
                 g_mqttConnected ? "CONNECTED" : "DISCONNECTED");
        dcnRespond(resp);
        Serial.print(F("[MQTT] Server: ")); Serial.print(g_mqttServer->name);
        Serial.print(F(" ("));              Serial.print(g_mqttServer->host); Serial.println(F(")"));
        for (uint8_t i = 0; i < MQTT_SERVER_COUNT; i++) {
            Serial.print(F("[MQTT]   MQTT,")); Serial.print(MQTT_SERVERS[i].name);
            Serial.print(F("  (or MQTT,"));    Serial.print(MQTT_SERVERS[i].id); Serial.println(F(")"));
        }
        return;
    }

    const MqttServer *srv = nullptr;
    for (uint8_t i = 0; i < MQTT_SERVER_COUNT; i++) {
        char num[4]; snprintf(num, sizeof(num), "%u", MQTT_SERVERS[i].id);
        if (strcmp(arg, MQTT_SERVERS[i].name) == 0 || strcmp(arg, num) == 0) srv = &MQTT_SERVERS[i];
    }
    if (!srv) {
        snprintf(resp, sizeof(resp), "/%02d%02d:MQTT,DL1,%s,ERR_ARG:XX",
                 g_dcnAddr, g_dcnLastFrom, g_uuid);
        dcnRespond(resp);
        return;
    }
    mqttServerSave(srv->id);
    if (srv == g_mqttServer) {      // already using it -- no reboot needed
        snprintf(resp, sizeof(resp), "/%02d%02d:MQTT,DL1,%s,%s,OK:XX",
                 g_dcnAddr, g_dcnLastFrom, g_uuid, srv->name);
        dcnRespond(resp);
        return;
    }
    snprintf(resp, sizeof(resp), "/%02d%02d:MQTT,DL1,%s,%s,REBOOTING:XX",
             g_dcnAddr, g_dcnLastFrom, g_uuid, srv->name);
    dcnRespond(resp);
    Serial.print(F("[MQTT] Switching to ")); Serial.print(srv->name); Serial.println(F(" -- rebooting"));
    datalogFlushBuffer(); countersSaveNow();
    Serial.flush(); delay(200); ESP.restart();
}

// ---------------------------------------------------------------------------
static void executeMainCommand(const char *cmd)
{
    if (strcmp(cmd, "PING") == 0) {
        char resp[48];
        snprintf(resp, sizeof(resp), "/%02d%02d:PING,DL1,%s,ONLINE:XX", g_dcnAddr, g_dcnLastFrom, g_uuid);
        dcnRespond(resp);
    }
    else if (strcmp(cmd, "ROLLCALL") == 0) {
        uint32_t rangMs = ROLLCALL_MAX_MS - ROLLCALL_MIN_MS;
        uint32_t randMs = ROLLCALL_MIN_MS + (esp_random() % rangMs);
        unsigned long t0 = millis();
        while ((millis() - t0) < randMs) {
            ArduinoOTA.handle();
            server.handleClient();
            mqttLoop();
            splashUpdate();
            pollInputs();
            delay(5);
        }
        char resp[64];
        snprintf(resp, sizeof(resp), "/%02d%02d:PING,DL1,%s,ONLINE:XX", g_dcnAddr, g_dcnLastFrom, g_uuid);
        dcnRespond(resp);
    }
    else if (strcmp(cmd, "VERSION") == 0 || strcmp(cmd, "VER") == 0) {
        char resp[64];
        snprintf(resp, sizeof(resp), "/%02d%02d:VERSION,DL1,%s,%s,%s:XX",
                 g_dcnAddr, g_dcnLastFrom, g_uuid, FW_VERSION, FW_REVISION);
        dcnRespond(resp);
    }
    else if (strcmp(cmd, "STATE") == 0)  { dcnSendUpdate(); }
    else if (strcmp(cmd, "STATUS") == 0) {
        char resp[112];
        snprintf(resp, sizeof(resp), "/%02d%02d:STATUS,DL1,%s,%lu,%lu,%d,%u:XX",
                 g_dcnAddr, g_dcnLastFrom, g_uuid,
                 (unsigned long)g_eventCount, (unsigned long)g_totalSec,
                 g_wifiConnected ? WiFi.RSSI() : 0, g_dcnAddr);
        dcnRespond(resp);
        httpPostStatus(); mqttPublishStatus(); mqttPublishHeartbeat();
    }
    else if (strcmp(cmd, "RESET") == 0) { onResetAsserted(); }
    else if (strcmp(cmd, "UUID") == 0) {
        char resp[48];
        snprintf(resp, sizeof(resp), "/%02d%02d:UUID,DL1,%s:XX", g_dcnAddr, g_dcnLastFrom, g_uuid);
        dcnRespond(resp);
    }
    else if (strncmp(cmd, "RY1,", 4) == 0) {
        const char *arg = cmd + 4;
        if      (strcmp(arg, "1") == 0) relaySet(1);
        else if (strcmp(arg, "0") == 0) relaySet(0);
        dcnSendUpdate();
    }
    else if (strncmp(cmd, "LOG", 3) == 0) {
        if (cmd[3] == ',' && cmd[4] != '\0') {
            uint16_t reqCount = (uint16_t)atoi(cmd+4);
            if (reqCount == 0 || reqCount > g_eepromRecordCount) reqCount = g_eepromRecordCount;
            if (!g_eepromOk || g_eepromRecordCount == 0) { dprintln(F("[Log] No records")); return; }
            uint16_t start = g_eepromRecordCount - reqCount;
            for (uint16_t i = 0; i < reqCount; i++) {
                uint32_t epoch, eventNum, durationSec, totalSec;
                if (!eepromReadRecord(start+i, epoch, eventNum, durationSec, totalSec)) continue;
                char tsBuf[24]; epochToStr(epoch, tsBuf, sizeof(tsBuf));
                char resp[96];
                snprintf(resp, sizeof(resp), "/%02d%02d:LOG,DL1,%s,%u,%lu,%s,%lu,%lu:XX",
                         g_dcnAddr, g_dcnLastFrom, g_uuid, (unsigned)(start+i+1),
                         (unsigned long)eventNum, tsBuf, (unsigned long)durationSec, (unsigned long)totalSec);
                dcnRespond(resp);
            }
        } else {
            uint16_t reqCount = min((uint16_t)20, g_eepromRecordCount);
            if (!g_eepromOk || g_eepromRecordCount == 0) { dprintln(F("[Log] No records")); return; }
            uint16_t start = g_eepromRecordCount - reqCount;
            Serial.println(F("[Log] Last 20 records:"));
            for (uint16_t i = 0; i < reqCount; i++) {
                uint32_t epoch, eventNum, durationSec, totalSec;
                if (!eepromReadRecord(start+i, epoch, eventNum, durationSec, totalSec)) continue;
                char tsBuf[24]; epochToStr(epoch, tsBuf, sizeof(tsBuf));
                char line[80];
                snprintf(line, sizeof(line), "  %4u | %5lu | %s | %11lu | %10lu",
                    (unsigned)(start+i+1), (unsigned long)eventNum, tsBuf,
                    (unsigned long)durationSec, (unsigned long)totalSec);
                Serial.println(line);
            }
        }
    }
    else if (strcmp(cmd, "QUIET") == 0)   { g_quietMode = true;  Serial.println(F("[DCN] Quiet ON")); }
    else if (strcmp(cmd, "VERBOSE") == 0) { g_quietMode = false; Serial.println(F("[DCN] Verbose ON")); }
    else if (strcmp(cmd, "OLED") == 0) {
        if (g_oledOk) { g_oledPage=(g_oledPage+1)%2; g_lastOledFlip=millis(); }
    }
    else if (strcmp(cmd, "WIFI") == 0) {
        Serial.print(F("[WiFi] SSID  : ")); Serial.println(g_wifiConnected ? WiFi.SSID() : String("N/A"));
        Serial.print(F("[WiFi] IP    : ")); Serial.println(g_wifiConnected ? WiFi.localIP().toString() : String("--"));
        Serial.print(F("[MQTT] State : ")); Serial.println(g_mqttConnected ? F("connected") : F("disconnected"));
        Serial.print(F("[NTP]  State : ")); Serial.println(g_ntpSynced ? F("synced") : F("not synced"));
    }
    else if (strcmp(cmd, "NET") == 0) {
        char resp[96];
        snprintf(resp, sizeof(resp), "/%02d%02d:NET,DL1,%s,%s,%s,%s,%s:XX",
                 g_dcnAddr, g_dcnLastFrom, g_uuid,
                 (g_wifiConnected && WiFi.status()==WL_CONNECTED) ? "CONNECTED" : "DISCONNECTED",
                 g_mqttConnected ? "CONNECTED" : "DISCONNECTED",
                 g_wifiConnected ? WiFi.localIP().toString().c_str() : "0.0.0.0",
                 g_uuid);
        dcnRespond(resp);
    }
    else if (strncmp(cmd, "SETADDR", 7) == 0) {
        if (cmd[7] == ',' && cmd[8] != '\0') {
            const char *arg = cmd+8;
            if (strcmp(arg,"CLEAR")==0 || strcmp(arg,"NONE")==0) {
                prefs.begin(DCN_ADDR_PREFS_NS,false); prefs.putUChar(DCN_ADDR_PREFS_KEY,DCN_ADDR_UNSET); prefs.end();
                g_dcnAddr = DCN_DEFAULT_ADDR;
                char resp[56]; snprintf(resp,sizeof(resp),"/%02d%02d:SETADDR,DL1,%s,CLEARED:XX",g_dcnAddr,g_dcnLastFrom,g_uuid);
                dcnRespond(resp);
            } else {
                int val = atoi(arg);
                if (val >= 0 && val <= 99) {
                    prefs.begin(DCN_ADDR_PREFS_NS,false); prefs.putUChar(DCN_ADDR_PREFS_KEY,(uint8_t)val); prefs.end();
                    g_dcnAddr = (uint8_t)val;
                    char resp[56]; snprintf(resp,sizeof(resp),"/%02d%02d:SETADDR,DL1,%s,%02d:XX",g_dcnAddr,g_dcnLastFrom,g_uuid,val);
                    dcnRespond(resp);
                }
            }
        } else {
            prefs.begin(DCN_ADDR_PREFS_NS,true);
            uint8_t stored = prefs.getUChar(DCN_ADDR_PREFS_KEY,DCN_ADDR_UNSET); prefs.end();
            char resp[64];
            snprintf(resp,sizeof(resp),"/%02d%02d:SETADDR,DL1,%s,%02d,%s:XX",
                     g_dcnAddr,g_dcnLastFrom,g_uuid,g_dcnAddr,
                     (stored==DCN_ADDR_UNSET)?"DEFAULT":"STORED");
            dcnRespond(resp);
        }
    }
    else if (strncmp(cmd, "LINKALERT,", 10) == 0) {
        const char *arg = cmd + 10;
        bool newVal;
        if (strcmp(arg, "1") == 0 || strcmp(arg, "ON") == 0)       newVal = true;
        else if (strcmp(arg, "0") == 0 || strcmp(arg, "OFF") == 0) newVal = false;
        else {
            char resp[64];
            snprintf(resp, sizeof(resp), "/%02d%02d:LINKALERT,DL1,%s,%s:XX",
                     g_dcnAddr, g_dcnLastFrom, g_uuid,
                     g_linkAlertEnabled ? "ON" : "OFF");
            dcnRespond(resp);
            return;
        }
        g_linkAlertEnabled = newVal;
        prefs.begin(LINKALERT_PREFS_NS, false);
        prefs.putBool(LINKALERT_PREFS_KEY, g_linkAlertEnabled);
        prefs.end();
        Serial.print(F("[LINKALERT] Set to ")); Serial.println(g_linkAlertEnabled ? F("ON") : F("OFF"));
        char resp[64];
        snprintf(resp, sizeof(resp), "/%02d%02d:LINKALERT,DL1,%s,%s:XX",
                 g_dcnAddr, g_dcnLastFrom, g_uuid,
                 g_linkAlertEnabled ? "ON" : "OFF");
        dcnRespond(resp);
    }
    else if (strncmp(cmd, "SPLASH", 6) == 0) {
        if (!g_oledOk) { char r[52]; snprintf(r,sizeof(r),"/%02d%02d:SPLASH,DL1,%s,NO_OLED:XX",g_dcnAddr,g_dcnLastFrom,g_uuid); dcnRespond(r); return; }
        if (cmd[6] == ',' && cmd[7] != '\0') {
            int mins = atoi(cmd+7); if (mins < 0) mins = 0;
            prefs.begin(SPLASH_PREFS_NS,false); prefs.putUChar(SPLASH_PREFS_KEY,(uint8_t)mins); prefs.end();
            g_splashIntervalMs = (mins > 0) ? (unsigned long)mins * 60000UL : 0;
            g_splashLastAuto   = millis();
            char r[64]; snprintf(r,sizeof(r),"/%02d%02d:SPLASH,DL1,%s,INTERVAL,%d:XX",g_dcnAddr,g_dcnLastFrom,g_uuid,mins); dcnRespond(r);
            if (mins > 0) splashTrigger();
        } else {
            char r[48]; snprintf(r,sizeof(r),"/%02d%02d:SPLASH,DL1,%s,OK:XX",g_dcnAddr,g_dcnLastFrom,g_uuid); dcnRespond(r);
            splashTrigger();
        }
    }
    else if (strcmp(cmd, "WIFISETUP") == 0) { runApMode(); }

    // -----------------------------------------------------------------------
    //  OPMODE -- Rev 90
    // -----------------------------------------------------------------------
    else if (strncmp(cmd, "OPMODE", 6) == 0) {
        const char *arg = (cmd[6] == ',') ? cmd + 7 : "";
        if (arg[0] == '\0') {
            char resp[64];
            snprintf(resp, sizeof(resp), "/%02d%02d:OPMODE,DL1,%s,%s:XX",
                     g_dcnAddr, g_dcnLastFrom, g_uuid,
                     g_opMode == OPMODE_BRIDGE ? "BRIDGE" : "ENDPOINT");
            dcnRespond(resp);
            Serial.print(F("[OPMODE] Current mode: "));
            Serial.println(g_opMode == OPMODE_BRIDGE ? F("BRIDGE") : F("ENDPOINT"));
        } else if (strcmp(arg, "ENDPOINT") == 0) {
            opmodeSave(OPMODE_ENDPOINT);
            char resp[64];
            snprintf(resp, sizeof(resp), "/%02d%02d:OPMODE,DL1,%s,ENDPOINT,REBOOTING:XX",
                     g_dcnAddr, g_dcnLastFrom, g_uuid);
            dcnRespond(resp);
            Serial.println(F("[OPMODE] Switching to ENDPOINT mode -- rebooting"));
            datalogFlushBuffer(); countersSaveNow();
            Serial.flush(); delay(200); ESP.restart();
        } else if (strcmp(arg, "BRIDGE") == 0) {
            opmodeSave(OPMODE_BRIDGE);
            char resp[64];
            snprintf(resp, sizeof(resp), "/%02d%02d:OPMODE,DL1,%s,BRIDGE,REBOOTING:XX",
                     g_dcnAddr, g_dcnLastFrom, g_uuid);
            dcnRespond(resp);
            Serial.println(F("[OPMODE] Switching to BRIDGE mode -- rebooting"));
            datalogFlushBuffer(); countersSaveNow();
            Serial.flush(); delay(200); ESP.restart();
        } else {
            char resp[64];
            snprintf(resp, sizeof(resp), "/%02d%02d:OPMODE,DL1,%s,ERR_ARG:XX",
                     g_dcnAddr, g_dcnLastFrom, g_uuid);
            dcnRespond(resp);
        }
    }

    // -----------------------------------------------------------------------
    //  BRIDGECH -- Rev 90
    // -----------------------------------------------------------------------
    else if (strncmp(cmd, "BRIDGECH", 8) == 0) {
        const char *arg = (cmd[8] == ',') ? cmd + 9 : "";
        if (arg[0] == '\0') {
            char resp[64];
            snprintf(resp, sizeof(resp), "/%02d%02d:BRIDGECH,DL1,%s,%u:XX",
                     g_dcnAddr, g_dcnLastFrom, g_uuid, g_bridgeChannel);
            dcnRespond(resp);
            Serial.print(F("[BRIDGECH] Current channel: ")); Serial.println(g_bridgeChannel);
        } else {
            int ch = atoi(arg);
            if (ch >= 1 && ch <= 13) {
                bridgeChSave((uint8_t)ch);
                char resp[64];
                snprintf(resp, sizeof(resp), "/%02d%02d:BRIDGECH,DL1,%s,%u:XX",
                         g_dcnAddr, g_dcnLastFrom, g_uuid, g_bridgeChannel);
                dcnRespond(resp);
                Serial.print(F("[BRIDGECH] Channel set to ")); Serial.println(g_bridgeChannel);
                if (g_opMode == OPMODE_BRIDGE) {
                    Serial.println(F("[BRIDGECH] Reboot required to apply in BRIDGE mode"));
                }
            } else {
                char resp[64];
                snprintf(resp, sizeof(resp), "/%02d%02d:BRIDGECH,DL1,%s,ERR_RANGE:XX",
                         g_dcnAddr, g_dcnLastFrom, g_uuid);
                dcnRespond(resp);
                Serial.println(F("[BRIDGECH] Error: channel must be 1-13"));
            }
        }
    }

    else if (strcmp(cmd, "CONFIG") == 0) {
        char uptimeBuf[24]; formatDuration((uint32_t)(millis()/1000UL), uptimeBuf, sizeof(uptimeBuf));
        char timeStr[24]; getTimeString(timeStr, sizeof(timeStr));
        prefs.begin(PREFS_NAMESPACE, true);
        String storedSsid = prefs.getString(PREFS_KEY_SSID, "");
        prefs.end();
        prefs.begin(DCN_ADDR_PREFS_NS, true);
        uint8_t storedDcnAddrCfg = prefs.getUChar(DCN_ADDR_PREFS_KEY, DCN_ADDR_UNSET);
        prefs.end();
        prefs.begin(RELAY_PREFS_NS, true);
        uint8_t savedRelay = prefs.getUChar(RELAY_PREFS_KEY, 0);
        prefs.end();
        uint8_t liveRelay = digitalRead(DO1_PIN);
        uint8_t di1State  = (digitalRead(DI1_PIN) == LOW) ? 1 : 0;
        Serial.println(F("============= ARGUS CONFIG ============="));
        Serial.print(F("[Config] UUID              : ")); Serial.println(g_uuid);
        Serial.print(F("[Config] Firmware          : ")); Serial.println(F(FW_FULL));
        Serial.print(F("[Config] Uptime            : ")); Serial.println(uptimeBuf);
        Serial.print(F("[Config] Time              : ")); Serial.println(timeStr);
        Serial.print(F("[Config] Op Mode           : ")); Serial.println(g_opMode == OPMODE_BRIDGE ? F("BRIDGE") : F("ENDPOINT"));
        Serial.print(F("[Config] Bridge channel    : ")); Serial.println(g_bridgeChannel);
        Serial.print(F("[Config] NTP               : ")); Serial.println(g_ntpSynced ? F("synced") : F("not synced"));
        Serial.print(F("[Config] NTP server 1      : ")); Serial.println(F(NTP_SERVER1));
        Serial.print(F("[Config] NTP server 2      : ")); Serial.println(F(NTP_SERVER2));
        Serial.print(F("[Config] NTP resync intvl  : ")); Serial.print(NTP_RESYNC_MS / 3600000UL); Serial.println(F(" h"));
        if (g_ntpLastSyncMs > 0) {
            uint32_t ageSec = (uint32_t)((millis() - g_ntpLastSyncMs) / 1000UL);
            Serial.print(F("[Config] NTP last sync     : ")); Serial.print(ageSec); Serial.println(F(" s ago"));
        } else {
            Serial.println(F("[Config] NTP last sync     : never"));
        }
        Serial.print(F("[Config] WiFi stored SSID  : ")); Serial.println(storedSsid.length() ? storedSsid : String("(none)"));
        Serial.print(F("[Config] WiFi status       : ")); Serial.println(g_wifiConnected ? F("connected") : F("disconnected"));
        if (g_wifiConnected) {
            Serial.print(F("[Config] WiFi active SSID  : ")); Serial.println(WiFi.SSID());
            Serial.print(F("[Config] WiFi IP           : ")); Serial.println(WiFi.localIP().toString());
            Serial.print(F("[Config] WiFi RSSI         : ")); Serial.print(WiFi.RSSI()); Serial.println(F(" dBm"));
            uint8_t mac[6]; WiFi.macAddress(mac);
            char macStr[18];
            snprintf(macStr, sizeof(macStr), "%02X:%02X:%02X:%02X:%02X:%02X",
                     mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
            Serial.print(F("[Config] WiFi MAC          : ")); Serial.println(macStr);
        }
        Serial.print(F("[Config] MQTT server       : ")); Serial.print(g_mqttServer->name);
        Serial.print(F(" ("));                             Serial.print(g_mqttServer->host); Serial.println(F(")"));
        Serial.print(F("[Config] MQTT library      : ")); Serial.println(F("PubSubClient + WiFiClientSecure"));
        Serial.print(F("[Config] MQTT status       : ")); Serial.println(g_mqttConnected ? F("connected") : F("disconnected"));
        Serial.print(F("[Config] MQTT last pub     : "));
        if (g_lastMqttTime[0] != '\0' && strcmp(g_lastMqttTime, "never") != 0)
            { Serial.print(g_lastMqttOk ? F("OK at ") : F("FAILED at ")); Serial.println(g_lastMqttTime); }
        else Serial.println(F("never"));
        Serial.print(F("[Config] Server path (SRVR): ")); Serial.println(g_srvrPathOk ? F("UP") : F("DOWN"));
        Serial.print(F("[Config] ACK miss count    : ")); Serial.print(g_srvrAckMissCount);
        Serial.print(F(" of ")); Serial.println(SRVR_ACK_MISS_MAX);
        Serial.print(F("[Config] HTTP last POST    : "));
        if (g_lastPostTime[0] != '\0' && strcmp(g_lastPostTime, "never") != 0)
            { Serial.print(g_lastPostOk ? F("OK at ") : F("FAILED at ")); Serial.println(g_lastPostTime); }
        else Serial.println(F("FAILED at never"));
        Serial.print(F("[Config] Link alert        : ")); Serial.println(g_linkAlertEnabled ? F("ON") : F("OFF"));
        Serial.print(F("[Config] DCN address       : ")); Serial.println(g_dcnAddr);
        Serial.print(F("[Config] DCN addr source   : "));
        if (storedDcnAddrCfg != DCN_ADDR_UNSET) { Serial.print(F("stored (")); Serial.print(storedDcnAddrCfg); Serial.println(F(")")); }
        else { Serial.print(F("default (")); Serial.print(DCN_DEFAULT_ADDR); Serial.println(F(")")); }
        Serial.print(F("[Config] DCN baud          : ")); Serial.println(DCN_BAUD);
        Serial.print(F("[Config] DCN mode          : ")); Serial.println(g_quietMode ? F("QUIET") : F("VERBOSE"));
        Serial.print(F("[Config] Event pin (DI1)   : ")); Serial.println(di1State ? F("CLOSED") : F("OPEN"));
        Serial.print(F("[Config] RY1 relay live    : ")); Serial.println(liveRelay ? F("ON") : F("OFF"));
        Serial.print(F("[Config] RY1 relay saved   : ")); Serial.println(savedRelay ? F("ON") : F("OFF"));
        Serial.print(F("[Config] OLED (any)        : ")); Serial.println(g_oledOk       ? F("OK") : F("not found"));
        Serial.print(F("[Config] OLED SSD1306      : ")); Serial.println(g_oledSsd1306Ok ? F("OK") : F("not found"));
        Serial.print(F("[Config] OLED SSD1309      : ")); Serial.println(g_oledSsd1309Ok ? F("OK") : F("not found"));
        Serial.print(F("[Config] ADS1115           : ")); Serial.println(g_adsOk    ? F("OK") : F("not found"));
        Serial.print(F("[Config] DS18B20           : ")); Serial.println(g_dsAOk    ? F("OK") : F("not found"));
        Serial.print(F("[Config] EEPROM            : ")); Serial.println(g_eepromOk ? F("OK") : F("not found"));
        Serial.print(F("[Config] V0 (ch0)          : ")); Serial.print(g_voltage[0], 3); Serial.println(F(" V"));
        Serial.print(F("[Config] V1 (ch1)          : ")); Serial.print(g_voltage[1], 3); Serial.println(F(" V"));
        if (g_dsAOk && g_tempA > -999.0f) { Serial.print(F("[Config] Temperature       : ")); Serial.print(g_tempA, 1); Serial.println(F(" F")); }
        Serial.print(F("[Config] Event count       : ")); Serial.println((unsigned long)g_eventCount);
        { char totBuf[24]; formatDuration(g_totalSec, totBuf, sizeof(totBuf));
          Serial.print(F("[Config] Total time        : ")); Serial.println(totBuf); }
        Serial.print(F("[Config] EEPROM records    : ")); Serial.print(g_eepromRecordCount);
        Serial.print(F(" / ")); Serial.println(MAX_RECORDS);
        Serial.print(F("[Config] OTA hostname      : ")); Serial.println(F(OTA_HOSTNAME));
        Serial.print(F("[Config] LittleFS          : ")); Serial.println(g_littleFsOk ? F("OK") : F("FAILED"));
        Serial.print(F("[Config] DLOG enabled      : ")); Serial.println(g_datalogEnabled ? F("YES") : F("NO"));
        Serial.print(F("[Config] DLOG interval     : ")); Serial.print(g_datalogIntervalSec); Serial.println(F(" s"));
        Serial.print(F("[Config] DLOG buf rows     : ")); Serial.print(g_dlogBufCount); Serial.print(F(" / ")); Serial.println(DLOG_BUFFER_ROWS);
        Serial.print(F("[Config] DLOG file size    : ")); Serial.print(g_datalogBytes); Serial.println(F(" bytes"));
        Serial.print(F("[Config] DLOG cap          : ")); Serial.print(DLOG_MAX_BYTES); Serial.println(F(" bytes (1 MB)"));
        Serial.print(F("[Config] Status seq        : ")); Serial.println((unsigned long)g_statusSeq);
        Serial.print(F("[Config] WiFi reconnect ms : ")); Serial.println(WIFI_RECONNECT_MS);
        Serial.print(F("[Config] ESP-NOW           : ")); Serial.println(g_espNowOk ? F("ON") : F("OFF"));
        Serial.print(F("[Config] ESP-NOW channel   : ")); Serial.println(g_espNowChannel);
        Serial.print(F("[Config] ESP-NOW TX count  : ")); Serial.println(g_espNowTxCount);
        Serial.print(F("[Config] ESP-NOW RX count  : ")); Serial.println(g_espNowRxCount);
        Serial.print(F("[Config] Bridge RX RS485   : ")); Serial.println(g_bridgeRxRs485);
        Serial.print(F("[Config] Bridge RX ESP-NOW : ")); Serial.println(g_bridgeRxEspNow);
        Serial.print(F("[Config] Bridge RX USB     : ")); Serial.println(g_bridgeRxUsb);
        Serial.println(F("========================================"));
    }
    else if (strcmp(cmd, "MQTT6146") == 0) {
        mqttDiagDump();
    }
    else if (strcmp(cmd, "ESPNOW") == 0) {
        Serial.println(F(""));
        Serial.println(F("======== ARGUS ESP-NOW STATUS ========="));
        Serial.print(F("[ESPNOW] Enabled       : ")); Serial.println(g_espNowOk ? F("YES") : F("NO"));
        Serial.print(F("[ESPNOW] Channel       : ")); Serial.println(g_espNowChannel);
        Serial.print(F("[ESPNOW] TX count      : ")); Serial.println(g_espNowTxCount);
        Serial.print(F("[ESPNOW] RX count      : ")); Serial.println(g_espNowRxCount);
        Serial.print(F("[ESPNOW] Drop count    : ")); Serial.println(g_espNowDropCount);
        Serial.print(F("[ESPNOW] WiFi channel  : "));
        if (g_wifiConnected && WiFi.status() == WL_CONNECTED) {
            uint8_t ch = 0; wifi_second_chan_t sec;
            esp_wifi_get_channel(&ch, &sec);
            Serial.println(ch);
        } else { Serial.println(F("N/A (WiFi not connected)")); }
        char resp[64];
        snprintf(resp, sizeof(resp), "/%02d%02d:ESPNOW,DL1,%s,%s,%u:XX",
                 g_dcnAddr, g_dcnLastFrom, g_uuid,
                 g_espNowOk ? "ON" : "OFF", g_espNowChannel);
        dcnRespond(resp);
        Serial.println(F("======================================="));
        Serial.println(F(""));
    }
    else if (strcmp(cmd, "INIT") == 0) {
        datalogFlushBuffer();
        countersSaveNow();
        factoryInit();
        char resp[48]; snprintf(resp,sizeof(resp),"/%02d%02d:INIT,DL1,%s,OK:XX",g_dcnAddr,g_dcnLastFrom,g_uuid);
        dcnRespond(resp);
        Serial.flush(); delay(200); ESP.restart();
    }
    else if (strcmp(cmd, "REBOOT") == 0) {
        datalogFlushBuffer();
        countersSaveNow();
        char resp[48]; snprintf(resp,sizeof(resp),"/%02d%02d:REBOOT,DL1,%s,OK:XX",g_dcnAddr,g_dcnLastFrom,g_uuid);
        dcnRespond(resp);
        Serial.flush(); delay(100); ESP.restart();
    }
    else if (strcmp(cmd, "HELP") == 0) {
        Serial.println(F(""));
        Serial.print(F("======= ")); Serial.print(F(FW_FULL)); Serial.println(F(" COMMANDS ========"));
        Serial.println(F("  NET           -- network status DCN response"));
        Serial.println(F("  PING          -- PING response"));
        Serial.println(F("  ROLLCALL      -- random delay then PING"));
        Serial.println(F("  STATE         -- UPDATE response with all I/O"));
        Serial.println(F("  STATUS        -- full status + MQTT publish"));
        Serial.println(F("  RESET         -- clear event counters and EEPROM log"));
        Serial.println(F("  LOG[,n]       -- EEPROM event log"));
        Serial.println(F("  UUID          -- UUID response"));
        Serial.println(F("  RY1,1/RY1,0   -- relay on/off"));
        Serial.println(F("  QUIET/VERBOSE -- serial output mode"));
        Serial.println(F("  OLED          -- flip OLED page"));
        Serial.println(F("  WIFI          -- WiFi/MQTT status"));
        Serial.println(F("  CONFIG        -- full config dump"));
        Serial.println(F("  SPLASH[,xx]   -- ARGUS eye animation"));
        Serial.println(F("  WIFISETUP     -- enter AP config mode"));
        Serial.println(F("  LINKALERT,1/0 -- link-down OLED alert on/off"));
        Serial.println(F("  REBOOT        -- restart board"));
        Serial.println(F("  INIT          -- factory reset + reboot"));
        Serial.println(F("  SETADDR,n     -- set DCN address (0-99)"));
        Serial.println(F("  SETADDR,CLEAR -- revert DCN address to default"));
        Serial.println(F("  HELP          -- this list"));
        Serial.println(F("  VERsion       -- return version numbers"));
        Serial.println(F(""));
        Serial.println(F("  --- Operating Mode (Rev 90) ---"));
        Serial.println(F("  OPMODE              -- report current mode (ENDPOINT/BRIDGE)"));
        Serial.println(F("  OPMODE,ENDPOINT     -- switch to endpoint mode + reboot"));
        Serial.println(F("  OPMODE,BRIDGE       -- switch to bridge mode + reboot"));
        Serial.println(F("  BRIDGECH            -- report bridge ESP-NOW channel"));
        Serial.println(F("  BRIDGECH,n          -- set bridge channel (1-13) + save"));
        Serial.println(F(""));
        Serial.println(F("  --- MQTT Server (Rev 104) ---"));
        Serial.println(F("  MQTT                -- report selected server + state"));
        Serial.println(F("  MQTT,SRS            -- use the SRS server (default) + reboot"));
        Serial.println(F("  MQTT,HIVEMQ         -- use HiveMQ + reboot"));
        Serial.println(F(""));
        Serial.println(F("  --- Diagnostics ---"));
        Serial.println(F("  MQTT6146      -- MQTT broker/topic/ACK/library diagnostic dump"));
        Serial.println(F("  ESPNOW        -- ESP-NOW bridge status (channel, TX/RX counts)"));
        Serial.println(F(""));
        Serial.println(F("  --- Data Logger (LittleFS) ---"));
        Serial.println(F("  DLOG          -- report logger status"));
        Serial.println(F("  DLOG,ON       -- enable logging + save to NVS"));
        Serial.println(F("  DLOG,OFF      -- flush buffer, disable + save to NVS"));
        Serial.println(F("  DLOG,INTERVAL,n -- set interval in seconds (min 1) + save"));
        Serial.println(F("  DLOG,CLEAR    -- delete log file, reset byte counter"));
        Serial.println(F("  DLOG,DUMP     -- stream CSV to USB serial"));
        Serial.println(F("  DLOG,DUMP,USB -- stream CSV to USB serial"));
        Serial.println(F("  DLOG,DUMP,DCN -- stream CSV to DCN RS-485 port"));
        Serial.println(F("  DLOG,DUMP,BOTH-- stream CSV to both ports"));
        Serial.println(F("  CSV columns: timestamp,di1,voltage_0,voltage_1,tempF"));
        Serial.println(F("  Log file: /datalog.csv (LittleFS), 1 MB cap"));
        Serial.println(F(""));
        Serial.println(F("============================================="));
    }
    else { dprint(F("[CMD] Unknown: ")); dprintln(cmd); }
}

void executeCommand(const char *cmd)
{
    if (strncmp(cmd, "DLOG", 4) == 0) { executeDlogCommand(cmd); return; }
    if (strcmp(cmd, "MQTT") == 0 || strncmp(cmd, "MQTT,", 5) == 0) { executeMqttCommand(cmd); return; }
    executeMainCommand(cmd);
}

// ===========================================================================
//  checkSerialCommand
// ===========================================================================
void checkSerialCommand()
{
    static char   usbBuf[128]; static uint8_t usbPos = 0;
    while (Serial.available()) {
        char c = (char)Serial.read();
        if (c == '\x08' || c == '\x7f') {
            if (usbPos > 0) { usbPos--; if (!g_quietMode) { Serial.write('\x08'); Serial.write(' '); Serial.write('\x08'); } }
            continue;
        }
        if (!g_quietMode) Serial.print(c);
        if (c == '\n' || c == '\r') {
            usbBuf[usbPos] = '\0';
            if (usbPos > 0) { if (!g_quietMode) Serial.println(); processLine(usbBuf, usbPos, DCN_SRC_USB); }
            usbPos = 0;
        } else if (usbPos < sizeof(usbBuf)-1) usbBuf[usbPos++] = c;
    }
    static char   dcnBuf[128]; static uint8_t dcnPos = 0;
    while (DCN_SERIAL.available()) {
        char c = (char)DCN_SERIAL.read();
        if (c == '\x08' || c == '\x7f') { if (dcnPos > 0) dcnPos--; continue; }
        if (c == '\n' || c == '\r') {
            dcnBuf[dcnPos] = '\0';
            if (dcnPos > 0) { dprint(F("[DCN PORT RX] ")); dprintln(dcnBuf); processLine(dcnBuf, dcnPos, DCN_SRC_RS485); }
            dcnPos = 0;
        } else if (dcnPos < sizeof(dcnBuf)-1) dcnBuf[dcnPos++] = c;
    }
}

// ===========================================================================
//  ESP-NOW DCN Bridge
// ===========================================================================

static void onEspNowReceive(const esp_now_recv_info_t *info,
                             const uint8_t *data, int dataLen)
{
    if (g_espNowPktPending) {
        g_espNowDropCount++;
        return;
    }
    if (dataLen != (int)sizeof(EspNowDcnPacket)) return;
    memcpy((void *)&g_espNowPktBuf, data, sizeof(EspNowDcnPacket));
    g_espNowPktBuf.frame[ESPNOW_DCN_FRAME_MAX - 1] = '\0';
    g_espNowRxCount++;
    g_espNowPktPending = true;
}

static void onEspNowSent(const wifi_tx_info_t *mac_addr, esp_now_send_status_t status)
{
    if (status == ESP_NOW_SEND_SUCCESS)
        g_espNowTxCount++;
    else
        dprint(F("[ESPNOW] TX failed"));
}

// ---------------------------------------------------------------------------
//  espNowInit -- Rev 90: guards on WiFi.getMode() != WIFI_MODE_NULL
//  instead of g_wifiConnected, so it works in both ENDPOINT (WiFi connected
//  or not) and BRIDGE mode (no router, fixed channel from NVS).
// ---------------------------------------------------------------------------
void espNowInit()
{
    // Guard: WiFi radio must be initialised (WIFI_STA or WIFI_AP mode)
    if (WiFi.getMode() == WIFI_MODE_NULL) {
        Serial.println(F("[ESPNOW] Skipped -- WiFi radio not initialised"));
        return;
    }

    // Determine channel
    uint8_t ch = 0;
    if (g_opMode == OPMODE_BRIDGE) {
        // Bridge mode: use stored channel, ignore router
        ch = g_bridgeChannel;
    } else {
        // Endpoint mode: track router channel
        if (g_wifiConnected && WiFi.status() == WL_CONNECTED) {
            wifi_second_chan_t sec;
            esp_wifi_get_channel(&ch, &sec);
        }
        if (ch == 0) ch = 1;
    }

    if (g_espNowOk && ch == g_espNowChannel) return;

    if (g_espNowOk) {
        esp_now_deinit();
        g_espNowOk = false;
        Serial.println(F("[ESPNOW] Re-initialising (channel change)"));
    }

    g_espNowChannel = ch;

    if (esp_now_init() != ESP_OK) {
        Serial.println(F("[ESPNOW] Init FAILED"));
        return;
    }

    esp_now_register_recv_cb(onEspNowReceive);
    esp_now_register_send_cb(onEspNowSent);

    esp_now_peer_info_t peer = {};
    memcpy(peer.peer_addr, ESPNOW_BROADCAST, 6);
    peer.channel = g_espNowChannel;
    peer.encrypt = false;

    if (esp_now_add_peer(&peer) != ESP_OK) {
        Serial.println(F("[ESPNOW] Add broadcast peer FAILED"));
        esp_now_deinit();
        return;
    }

    g_espNowOk = true;
    Serial.print(F("[ESPNOW] Ready on channel ")); Serial.println(g_espNowChannel);
}

static void espNowSend(const char *dcnFrame, uint8_t originFlags)
{
    if (!g_espNowOk) return;
    EspNowDcnPacket pkt;
    pkt.originFlags = originFlags;
    memset(pkt.frame, 0, sizeof(pkt.frame));
    strncpy(pkt.frame, dcnFrame, ESPNOW_DCN_FRAME_MAX - 1);
    esp_now_send(ESPNOW_BROADCAST, (const uint8_t *)&pkt, sizeof(pkt));
    if (g_opMode == OPMODE_BRIDGE) g_bridgeTxEspNow++;
}

static void espNowLoop()
{
    // Channel drift check (endpoint mode only -- bridge uses fixed channel)
    if (g_opMode == OPMODE_ENDPOINT) {
        static unsigned long lastChCheckMs = 0;
        unsigned long now = millis();
        if ((now - lastChCheckMs) >= 10000UL) {
            lastChCheckMs = now;
            if (g_wifiConnected && WiFi.status() == WL_CONNECTED) {
                uint8_t ch = 0; wifi_second_chan_t sec;
                esp_wifi_get_channel(&ch, &sec);
                if (ch > 0 && ch != g_espNowChannel) {
                    Serial.print(F("[ESPNOW] Channel drift ("));
                    Serial.print(g_espNowChannel); Serial.print(F(" -> "));
                    Serial.print(ch); Serial.println(F(") -- reinit"));
                    espNowInit();
                }
            }
        }
    }

    if (!g_espNowPktPending) return;

    EspNowDcnPacket pkt;
    memcpy(&pkt, (const void *)&g_espNowPktBuf, sizeof(pkt));
    g_espNowPktPending = false;

    uint8_t frameLen = (uint8_t)strnlen(pkt.frame, ESPNOW_DCN_FRAME_MAX);
    if (frameLen == 0) return;

    if (pkt.originFlags & ESPNOW_ORIGIN_ESPNOW) {
        g_espNowDropCount++;
        dprint(F("[ESPNOW] Drop (loop flag): ")); dprintln(pkt.frame);
        return;
    }

    dprint(F("[ESPNOW RX] flags=0x"));
    dprint(pkt.originFlags, HEX);
    dprint(F(" frame=")); dprintln(pkt.frame);

    processLine(pkt.frame, frameLen, DCN_SRC_ESPNOW);
}

// ===========================================================================
//  Bridge Mode -- dedicated setup and loop  (Rev 90)
// ===========================================================================

void bridgeModeSetup()
{
    Serial.println(F(""));
    Serial.println(F("============================================"));
    Serial.print(F("   ")); Serial.println(F(FW_FULL));
    Serial.println(F("  BRIDGE MODE -- RS485 <-> ESP-NOW <-> USB"));
    Serial.println(F("============================================"));

    Serial.println(F("[I2C] Scanning bus..."));
    uint8_t devCount = 0;
    for (uint8_t addr = 1; addr < 127; addr++) {
        Wire.beginTransmission(addr);
        if (Wire.endTransmission() == 0) {
            Serial.print(F("[I2C] 0x"));
            if (addr < 16) Serial.print('0');
            Serial.println(addr, HEX);
            devCount++;
        }
        statusBlinkPoll();
    }
    Serial.print(F("[I2C] ")); Serial.print(devCount); Serial.println(F(" device(s) found"));

    g_dcnAddr = readDcnAddress();
    eepromInit();
    sensorsInit();
    datalogInit();

    Serial.print(F("[BRIDGE] Channel: ")); Serial.println(g_bridgeChannel);

    pinMode(DCN_DIR_PIN,    OUTPUT); digitalWrite(DCN_DIR_PIN, LOW);
    DCN_SERIAL.begin(DCN_BAUD, SERIAL_8N1, DCN_RX_PIN, DCN_TX_PIN);

    pinMode(MODE_PIN,       INPUT_PULLUP);
    pinMode(STARTSTOP_PIN,  INPUT_PULLUP);
    pinMode(EVENTRESET_PIN, INPUT_PULLUP);
    pinMode(DI1_PIN,        INPUT_PULLUP);

    // Initialise WiFi radio in STA mode (needed for ESP-NOW) but do NOT
    // attempt to connect to any router.
    WiFi.mode(WIFI_STA);
    WiFi.disconnect(false);

    espNowInit();   // uses g_bridgeChannel (fixed)

    if (g_espNowOk) {
        Serial.print(F("[BRIDGE] ESP-NOW ready on CH ")); Serial.println(g_bridgeChannel);
        oledBootStatus(BOOT_WIFI_Y, "ESP-NOW OK");
    } else {
        Serial.println(F("[BRIDGE] ESP-NOW FAILED"));
        oledBootStatus(BOOT_WIFI_Y, "ESP-NOW FAIL");
    }

    // STATUS LED solid in bridge mode -- no server path to wait for
    g_bootStatusSolid = true;
    digitalWrite(STATUS_PIN, HIGH);

    // LCD bridge banner
    lcdBridgeUpdate();

    oledBootStatus(BOOT_READY_Y, "BRIDGE READY");
    delay(500);

    Serial.println(F("[CMD] Type HELP for command list"));
    Serial.print(F("[BRIDGE] Ready -- CH:")); Serial.println(g_bridgeChannel);
}

void bridgeModeLoop()
{
    static unsigned long lastLcdMs   = 0;
    static unsigned long lastOledMs  = 0;
    unsigned long now = millis();

    checkSerialCommand();
    espNowLoop();
    statusBlinkPoll();

    // LED scanner
    {
        static uint8_t scanLed = 0; static unsigned long scanMs = 0;
        if ((now - scanMs) >= LED_SCAN_MS) {
            scanMs = now;
            digitalWrite(LED1_PIN, scanLed==0 ? HIGH : LOW);
            digitalWrite(LED2_PIN, scanLed==1 ? HIGH : LOW);
            digitalWrite(LED3_PIN, scanLed==2 ? HIGH : LOW);
            digitalWrite(LED4_PIN, scanLed==3 ? HIGH : LOW);
            scanLed = (scanLed+1) % 4;
        }
    }

    if ((now - lastLcdMs) >= OLED_DRAW_MS) {
        lastLcdMs = now;
        lcdBridgeUpdate();
    }

    if ((now - lastOledMs) >= OLED_DRAW_MS) {
        lastOledMs = now;
        oledDrawBridgeScreen();
    }

    // RUNNING LED heartbeat
    digitalWrite(RUNNING_PIN, ((now / 500) % 2) == 0 ? HIGH : LOW);
}

// ===========================================================================
//  Settings Menu
// ===========================================================================

#define MENU_ITEMS        5
#define MENU_DEBOUNCE_MS  200UL

static void waitRelease(uint8_t pin, unsigned long timeoutMs = 2000UL)
{
    unsigned long t0 = millis();
    while (digitalRead(pin) == LOW && (millis()-t0) < timeoutMs)
        { ArduinoOTA.handle(); server.handleClient(); delay(5); }
    delay(MENU_DEBOUNCE_MS);
}

static void settingsDraw(uint8_t item)
{
    oled.clearDisplay(); oled.setTextColor(SSD1306_WHITE);
    oled.drawRect(0,0,OLED_W,OLED_H,SSD1306_WHITE);
    oledPrintCentred("SETTINGS",0,BANNER_Y,OLED_W,1);
    oled.drawLine(1,DIV_Y1,OLED_W-2,DIV_Y1,SSD1306_WHITE);
    const char* labels[MENU_ITEMS] = {"1 UUID","2 WiFi Info","3 DCN Address","4 MQTT Info","5 Exit"};
    uint8_t startItem = (item >= 3 && MENU_ITEMS > 4) ? item - 2 : 0;
    for (uint8_t i = 0; i < 4 && (startItem+i) < MENU_ITEMS; i++) {
        uint8_t idx = startItem+i; int rowY = DIV_Y1+2+i*12; bool sel = (idx==item);
        if (sel) { oled.fillRect(1,rowY,OLED_W-2,11,SSD1306_WHITE); oled.setTextColor(SSD1306_BLACK); }
        else oled.setTextColor(SSD1306_WHITE);
        oled.setTextSize(1); oled.setCursor(4,rowY+2); oled.print(labels[idx]);
        oled.setTextColor(SSD1306_WHITE);
    }
    oled.display();
    char l0[LCD_COLS+1], l1[LCD_COLS+1];
    snprintf(l0,sizeof(l0),"%-16s","-- SETTINGS --");
    snprintf(l1,sizeof(l1),">%-15s",labels[item]);
    lcdPrint(l0,l1);
}

static void settingsDetail(uint8_t item)
{
    char lines[4][22]; memset(lines,0,sizeof(lines));
    switch(item) {
        case 0: snprintf(lines[0],sizeof(lines[0]),"UUID:"); snprintf(lines[1],sizeof(lines[1]),"%.12s",g_uuid); break;
        case 1:
            if (g_wifiConnected) {
                snprintf(lines[0],sizeof(lines[0]),"%.20s",WiFi.SSID().c_str());
                snprintf(lines[1],sizeof(lines[1]),"%s",WiFi.localIP().toString().c_str());
                snprintf(lines[2],sizeof(lines[2]),"RSSI: %d dBm",WiFi.RSSI());
            } else { snprintf(lines[0],sizeof(lines[0]),"Not connected"); }
            break;
        case 2:
            snprintf(lines[0],sizeof(lines[0]),"DCN Address: %02d",g_dcnAddr);
            snprintf(lines[2],sizeof(lines[2]),"Mode: %s",g_quietMode?"QUIET":"VERBOSE");
            break;
        case 3:
            snprintf(lines[0],sizeof(lines[0]),"%s",g_mqttConnected?"MQTT: connected":"MQTT: disconnected");
            snprintf(lines[1],sizeof(lines[1]),"Server: %s",g_mqttServer->name);
            snprintf(lines[2],sizeof(lines[2]),"ID: %s",g_deviceId);
            break;
        default: return;
    }
    oled.clearDisplay(); oled.setTextColor(SSD1306_WHITE);
    oled.drawRect(0,0,OLED_W,OLED_H,SSD1306_WHITE);
    const char* titles[4] = {"UUID","WiFi Info","DCN Address","MQTT Info"};
    oledPrintCentred(titles[item],0,BANNER_Y,OLED_W,1);
    oled.drawLine(1,DIV_Y1,OLED_W-2,DIV_Y1,SSD1306_WHITE);
    oled.setTextSize(1);
    for (uint8_t i=0;i<4;i++) { if (lines[i][0]=='\0') continue; oled.setCursor(3,DIV_Y1+3+i*11); oled.print(lines[i]); }
    oledPrintCentred("SEL=back",0,OLED_H-10,OLED_W,1);
    oled.display();
    lcdPrint(lines[0], lines[1][0] ? lines[1] : " ");
    while (true) { ArduinoOTA.handle(); server.handleClient(); mqttLoop(); if (digitalRead(EVENTRESET_PIN)==LOW) { waitRelease(EVENTRESET_PIN); break; } delay(10); }
}

void settingsMenu()
{
    uint8_t item = 0; settingsDraw(item); waitRelease(MODE_PIN);
    bool inMenu = true;
    while (inMenu) {
        ArduinoOTA.handle(); server.handleClient(); mqttLoop();
        wifiWatchdog(); ntpSyncIfNeeded(); datalogWrite();
        if (digitalRead(STARTSTOP_PIN)==LOW) { waitRelease(STARTSTOP_PIN); item=(item+1)%MENU_ITEMS; settingsDraw(item); }
        if (digitalRead(EVENTRESET_PIN)==LOW) {
            waitRelease(EVENTRESET_PIN);
            if (item==MENU_ITEMS-1) inMenu=false;
            else { settingsDetail(item); settingsDraw(item); }
        }
        delay(10);
    }
    if (g_oledOk) { oled.clearDisplay(); oled.display(); oled.ssd1306_command(SSD1306_DISPLAYON); g_lastOledFlip=millis(); }
    lcdPrint("ARGUS DL-1", FW_VERSION);
}

// ===========================================================================
//  Boot STATUS LED blink
// ===========================================================================
static void statusBlinkPoll()
{
    if (g_bootStatusSolid) return;
    unsigned long now = millis();
    if ((now - g_statusBlinkMs) >= 100UL) {
        g_statusBlinkMs    = now;
        g_statusBlinkState = !g_statusBlinkState;
        digitalWrite(STATUS_PIN, g_statusBlinkState ? HIGH : LOW);
    }
}

// ===========================================================================
//  setup
// ===========================================================================

void setup()
{
    pinMode(DO1_PIN,     OUTPUT); digitalWrite(DO1_PIN,     LOW);
    pinMode(LED1_PIN,    OUTPUT); digitalWrite(LED1_PIN,    LOW);
    pinMode(LED2_PIN,    OUTPUT); digitalWrite(LED2_PIN,    LOW);
    pinMode(LED3_PIN,    OUTPUT); digitalWrite(LED3_PIN,    LOW);
    pinMode(LED4_PIN,    OUTPUT); digitalWrite(LED4_PIN,    LOW);
    pinMode(STATE1_PIN,  OUTPUT); digitalWrite(STATE1_PIN,  LOW);
    pinMode(STATUS_PIN,  OUTPUT); digitalWrite(STATUS_PIN,  LOW);
    pinMode(LINK_PIN,    OUTPUT); digitalWrite(LINK_PIN,    LOW);
    pinMode(RUNNING_PIN, OUTPUT); digitalWrite(RUNNING_PIN, LOW);

    esp_task_wdt_deinit();
    Serial.begin(9600);
    delay(500);
    Serial.flush();
    esp_log_level_set("*", ESP_LOG_NONE);

    g_bootStatusSolid  = false;
    g_statusBlinkMs    = millis();
    g_statusBlinkState = true;

    buildUuidFromMac();
    opmodeLoad();   // load g_opMode and g_bridgeChannel from NVS -- Rev 90
    mqttServerLoad();   // Rev 104 -- before AP mode, so the setup page shows it

    pinMode(MODE_PIN, INPUT_PULLUP);
    delay(10);
    if (digitalRead(MODE_PIN) == LOW) {
        Wire.begin(SDA_PIN, SCL_PIN);
        Wire.setClock(400000);
        lcdInit();
        oledInit();
        runApMode();
    }

    Wire.begin(SDA_PIN, SCL_PIN);
    Wire.setClock(400000);
    lcdInit();
    oledInit();

    argus_splash();
    oledDrawBootScreen();

    // -----------------------------------------------------------------------
    //  BRIDGE MODE -- dedicated path
    // -----------------------------------------------------------------------
    if (g_opMode == OPMODE_BRIDGE) {
        bridgeModeSetup();
        // Bridge mode never returns from loop()
        while (true) {
            bridgeModeLoop();
            vTaskDelay(1);
        }
    }

    // -----------------------------------------------------------------------
    //  ENDPOINT MODE -- normal full init
    // -----------------------------------------------------------------------
    Serial.println(F(""));
    Serial.println(F("============================================"));
    Serial.print(F("   ")); Serial.println(F(FW_FULL));
    Serial.println(F("  WiFi*NTP*EEPROM*HTTP*MQTT*OTA*LCD*OLED"));
    Serial.println(F("  ADS1115*DS18B20*DCN*LittleFS DataLogger"));
    Serial.println(F("============================================"));

    Serial.println(F("[I2C] Scanning bus..."));
    uint8_t devCount = 0;
    for (uint8_t addr = 1; addr < 127; addr++) {
        Wire.beginTransmission(addr);
        if (Wire.endTransmission() == 0) {
            Serial.print(F("[I2C] 0x"));
            if (addr < 16) Serial.print('0');
            Serial.println(addr, HEX);
            devCount++;
        }
        statusBlinkPoll();
    }
    Serial.print(F("[I2C] ")); Serial.print(devCount); Serial.println(F(" device(s) found"));

    g_dcnAddr = readDcnAddress();
    eepromInit();
    countersLoad();
    sensorsInit();
    datalogInit();

    prefs.begin(LINKALERT_PREFS_NS, true);
    g_linkAlertEnabled = prefs.getBool(LINKALERT_PREFS_KEY, true);
    prefs.end();
    Serial.print(F("[LINKALERT] ")); Serial.println(g_linkAlertEnabled ? F("ON") : F("OFF"));

    pinMode(DCN_DIR_PIN,    OUTPUT); digitalWrite(DCN_DIR_PIN, LOW);
    DCN_SERIAL.begin(DCN_BAUD, SERIAL_8N1, DCN_RX_PIN, DCN_TX_PIN);

    pinMode(MODE_PIN,       INPUT_PULLUP);
    pinMode(STARTSTOP_PIN,  INPUT_PULLUP);
    pinMode(EVENTRESET_PIN, INPUT_PULLUP);
    pinMode(DI1_PIN,        INPUT_PULLUP);

    wifiInit();   // calls connectToRouter() which now sets WiFi.mode(WIFI_STA) first
    statusBlinkPoll();
    if (g_wifiConnected) oledBootStatus(BOOT_WIFI_Y, "WiFi  OK");
    else                 oledBootStatus(BOOT_WIFI_Y, "WiFi  NO");

    ntpInit();
    statusBlinkPoll();
    webInit();
    otaInit();

    mqttInit();
    espNowInit();   // guards on WiFi.getMode() != WIFI_MODE_NULL
    statusBlinkPoll();
    if (g_mqttConnected) oledBootStatus(BOOT_MQTT_Y, "MQTT  OK");
    else                 oledBootStatus(BOOT_MQTT_Y, "MQTT  NO");

    oledBootStatus(BOOT_SRVR_Y, "SRVR     ");
    if (g_mqttConnected) {
        mqttPublishStatus();
        unsigned long srvrStart = millis();
        while (!g_srvrPathOk && (millis() - srvrStart) < SRVR_ACK_BOOT_TIMEOUT_MS) {
            g_mqtt.loop();
            statusBlinkPoll();
            delay(10);
        }
    }
    if (g_srvrPathOk) oledBootStatus(BOOT_SRVR_Y, "SRVR  OK");
    else              oledBootStatus(BOOT_SRVR_Y, "SRVR  NO");

    if (g_wifiConnected && g_mqttConnected && g_srvrPathOk) {
        g_bootStatusSolid = true;
        digitalWrite(STATUS_PIN, HIGH);
        Serial.println(F("[STATUS] Boot complete -- STATUS LED solid"));
    } else {
        Serial.println(F("[STATUS] Boot incomplete -- STATUS LED blinking"));
    }

    g_switchClosed = (digitalRead(DI1_PIN) == LOW);
    g_resetActive  = (digitalRead(EVENTRESET_PIN) == LOW);

    readVoltages();
    tempRequestConversion();
    delay(TEMP_CONV_MS);
    statusBlinkPoll();
    tempCollectResult();

    relayRestore();

    prefs.begin(SEQ_PREFS_NS, true);
    g_statusSeq = (uint32_t)prefs.getULong(SEQ_PREFS_KEY, 0UL);
    prefs.end();

    prefs.begin(SPLASH_PREFS_NS, true);
    uint8_t savedMins = prefs.getUChar(SPLASH_PREFS_KEY, 0);
    prefs.end();
    if (savedMins > 0) {
        g_splashIntervalMs = (unsigned long)savedMins * 60000UL;
        g_splashLastAuto   = millis();
    }

    oledBootStatus(BOOT_READY_Y, "READY OK");
    delay(500);

    Serial.print(F("[Config] Op Mode       : ")); Serial.println(F("ENDPOINT"));
    Serial.print(F("[Config] DLOG enabled  : ")); Serial.println(g_datalogEnabled ? F("YES") : F("NO"));
    Serial.print(F("[Config] DLOG interval : ")); Serial.print(g_datalogIntervalSec); Serial.println(F(" s"));
    Serial.print(F("[Config] DLOG file     : ")); Serial.print(g_datalogBytes);       Serial.println(F(" bytes"));
    Serial.println(F("[CMD] Type HELP for command list"));
    Serial.println(F("[Ready] Waiting for events...\n"));

    lcdPrint("ARGUS", "Ready " FW_VERSION);
}

// ===========================================================================
//  loop  (ENDPOINT mode only -- BRIDGE mode runs bridgeModeLoop())
// ===========================================================================

void loop()
{
    static unsigned long lastPollMs   = 0;
    static unsigned long lastStatusMs = 0;
    static unsigned long lastLcdMs    = 0;
    unsigned long now = millis();

    ArduinoOTA.handle();
    server.handleClient();
    checkSerialCommand();
    mqttLoop();
    espNowLoop();
    splashUpdate();
    statusBlinkPoll();
    countersSavePoll();
    wifiWatchdog();
    ntpSyncIfNeeded();

    if (g_pendingPingActive && (now - g_srvrAckCheckMs) >= SRVR_ACK_TIMEOUT_MS) {
        g_pendingPingActive = false;
        g_srvrAckMissCount++;
        Serial.print(F("[SRVR] ACK miss ")); Serial.print(g_srvrAckMissCount);
        Serial.print(F(" of ")); Serial.println(SRVR_ACK_MISS_MAX);
        if (g_srvrAckMissCount >= SRVR_ACK_MISS_MAX) {
            if (g_srvrPathOk) {
                g_srvrPathOk = false;
                digitalWrite(LINK_PIN, LOW);
                Serial.println(F("[SRVR] Path DOWN"));
            }
        }
    }

    if (g_splashIntervalMs > 0 && g_splashSM == SPL_SM_IDLE)
        if ((now - g_splashLastAuto) >= g_splashIntervalMs) { g_splashLastAuto = now; splashTrigger(); }

    static unsigned long lastVoltageMs = 0;
    if ((now - lastVoltageMs) >= VOLTAGE_POLL_MS) { lastVoltageMs = now; readVoltages(); }

    static unsigned long lastTempReqMs = 0;
    if ((now - lastTempReqMs) >= TEMP_POLL_MS) { lastTempReqMs = now; tempRequestConversion(); }
    if (g_tempPending && (now - g_tempRequestedAt) >= TEMP_CONV_MS) tempCollectResult();

    if (g_datalogEnabled && g_littleFsOk) {
        if ((now - g_datalogLastMs) >= (unsigned long)g_datalogIntervalSec * 1000UL) {
            g_datalogLastMs = now;
            datalogWrite();
        }
    }

    if ((now - lastLcdMs) >= OLED_DRAW_MS) { lastLcdMs = now; lcdUpdate(); }

    {
        static uint8_t scanLed = 0; static unsigned long scanMs = 0;
        if ((now - scanMs) >= LED_SCAN_MS) {
            scanMs = now;
            digitalWrite(LED1_PIN, scanLed==0 ? HIGH : LOW);
            digitalWrite(LED2_PIN, scanLed==1 ? HIGH : LOW);
            digitalWrite(LED3_PIN, scanLed==2 ? HIGH : LOW);
            digitalWrite(LED4_PIN, scanLed==3 ? HIGH : LOW);
            scanLed = (scanLed+1) % 4;
        }
    }

    {
        static bool modeWasLow = false;
        bool modeNow = (digitalRead(MODE_PIN) == LOW);
        if (modeNow && !modeWasLow)       modeWasLow = true;
        else if (!modeNow && modeWasLow) { modeWasLow = false; settingsMenu(); }
    }

    if ((now - lastPollMs)   >= POLL_INTERVAL_MS)   { lastPollMs   = now; pollInputs(); }
    if ((now - lastStatusMs) >= STATUS_INTERVAL_MS) { lastStatusMs = now; printStatus(); }

    updateStatusLeds();
    linkAlertUpdate();
    oledUpdate();
}

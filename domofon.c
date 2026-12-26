/* Domofon v2 - hardened, faster, Momentum-compatible.
 *
 * RFID: EM4100 emulation via HAL DMA timer (one entry per half period).
 * NFC : Mifare UID listener (USE_NFC 1). New NFC HAL API (acquire/set_mode),
 *       works on Momentum and current official firmware.
 *
 * CRASH-SAFETY RULES enforced here:
 *  1. ALL furi_hal_rfid / furi_hal_nfc calls happen ONLY in the worker thread.
 *     The GUI thread never touches the HAL - it only sets flags under mutex.
 *     (Concurrent DMA start/stop from two threads = hard fault = reboot.)
 *  2. view_port_update is throttled - never spammed per step.
 *  3. furi_hal_rfid_init() is NEVER called: the firmware already initializes
 *     the RFID HAL at boot (targets/f7/src/main.c -> furi_hal_init), and the
 *     symbol is disabled for external apps (api_symbols.csv: "-").
 *  4. No HAL call is made while holding the state mutex.
 *
 * LEGAL: use only on intercoms you are authorized to test.
 */

#include <furi.h>
#include <furi_hal.h>
#include <furi_hal_rfid.h>
#include <gui/gui.h>
#include <notification/notification.h>
#include <notification/notification_messages.h>
#include <stdio.h>
#include <string.h>

#define USE_NFC 0 /* 1 = enable NFC (Mifare UID) mode */

#define KEYS_COUNT 40
#define BITS 64
#define PER (BITS * 2)
#define SPEEDS 4

typedef enum { ScMenu, ScWork } Screen;
typedef enum { KKeys, KBrute } Kind;
typedef enum { ModeRfid, ModeNfc } Mode;

typedef struct {
    const char* name;
    uint8_t id[5];
} Key;

/* Known system key patterns. NOTE: there is no universal "master key" that
 * opens every intercom - each vendor/system has its own key space. These are
 * common factory patterns seen in the wild; add your own building's keys here. */
static const Key keys[KEYS_COUNT] = {
    {"Metakom",       {0x01, 0, 0, 0, 0}},
    {"Metakom 2",     {0x00, 0, 0, 0, 0x01}},
    {"Metakom-M",     {0x0E, 0, 0, 0, 0}},
    {"Metakom-S",     {0x01, 0, 0, 0, 0x01}},
    {"Tagan",         {0x02, 0, 0, 0, 0}},
    {"Tagan 2",       {0x02, 0, 0, 0, 0x01}},
    {"Factorial",     {0x03, 0, 0, 0, 0}},
    {"Factorial 2",   {0x03, 0, 0, 0, 0x01}},
    {"StroyMaster",   {0x04, 0, 0, 0, 0}},
    {"Key-Service",   {0x05, 0, 0, 0, 0}},
    {"Key-Service 2", {0x05, 0, 0, 0, 0x01}},
    {"Elite",         {0x06, 0, 0, 0, 0}},
    {"Real",          {0x07, 0, 0, 0, 0}},
    {"Cyfral",        {0x08, 0, 0, 0, 0}},
    {"Cyfral 2",      {0x08, 0, 0, 0, 0x01}},
    {"Comax",         {0x09, 0, 0, 0, 0}},
    {"Vizit",         {0x0A, 0, 0, 0, 0}},
    {"Vizit 2",       {0x0A, 0, 0, 0, 0x01}},
    {"Tekom",         {0x0B, 0, 0, 0, 0}},
    {"Solo",          {0x0C, 0, 0, 0, 0}},
    {"Rainmann",      {0x0D, 0, 0, 0, 0}},
    {"Rainmann 2",    {0x0D, 0, 0, 0, 0x01}},
    {"Service 0F",    {0x0F, 0, 0, 0, 0}},
    {"Service 10",    {0x10, 0, 0, 0, 0}},
    {"Service 20",    {0x20, 0, 0, 0, 0}},
    {"Barrier",       {0x30, 0, 0, 0, 0}},
    {"Blokpost",      {0x31, 0, 0, 0, 0}},
    {"Raduga",        {0x32, 0, 0, 0, 0}},
    {"Pulsar",        {0x33, 0, 0, 0, 0}},
    {"Neva",          {0x34, 0, 0, 0, 0}},
    {"Baikal",        {0x35, 0, 0, 0, 0}},
    {"Elektron",      {0x36, 0, 0, 0, 0}},
    {"SKUD",          {0x37, 0, 0, 0, 0}},
    {"Gamma",         {0x38, 0, 0, 0, 0}},
    {"All zero",      {0x00, 0, 0, 0, 0}},
    {"All FF",        {0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
    {"Pattern 1",     {0x01, 0x02, 0x03, 0x04, 0x05}},
    {"Pattern 2",     {0x0A, 0x0B, 0x0C, 0x0D, 0x0E}},
    {"Pattern 3",     {0xA0, 0xA1, 0xA2, 0xA3, 0xA4}},
    {"Pattern 4",     {0xFE, 0xED, 0xFA, 0xCE, 0x01}},
};

static const char* spd_lbl[SPEEDS] = {"SLOW", "NORM", "FAST", "TURBO"};
/* Step interval in ms. TURBO cycles keys as fast as the DMA restart allows;
 * the real bottleneck is usually the intercom's own rate limiting. */
static const uint16_t spd_ms[SPEEDS] = {500, 300, 180, 60};

typedef struct {
    Gui* gui;
    ViewPort* vp;
    FuriMutex* mtx;
    NotificationApp* nt;
    FuriThread* th;

    volatile bool run;      /* worker thread alive */
    volatile bool quit;     /* app exit */
    volatile bool step_req; /* GUI asked worker for one manual step */
    volatile bool stop_req; /* GUI asked worker to stop session */

    Screen sc;
    Mode mode;
    Kind kind;
    uint8_t cur;  /* menu cursor */
    uint8_t idx;  /* current key index (KKeys) */
    uint8_t spd;
    bool auto_step;
    uint32_t cnt;
    uint8_t id[5]; /* EM4100 / current id */
    uint8_t uid[4];
    uint32_t dur[PER];
    uint32_t pulse[PER];
} App;

/* ---------- EM4100 encoding ---------- */

static uint64_t enc(const uint8_t* id) {
    uint64_t f = 0;

    /* 9-bit sync header (all ones) */
    for(uint8_t i = 0; i < 9; i++) f = (f << 1) | 1;

    /* 5 bytes -> 10 nibbles, each with even row parity */
    for(uint8_t b = 0; b < 5; b++) {
        for(uint8_t h = 0; h < 2; h++) {
            uint8_t n = h ? (uint8_t)(id[b] & 15) : (uint8_t)(id[b] >> 4);
            uint8_t o = 0;

            for(uint8_t k = 0; k < 4; k++) {
                uint8_t bit = (n >> (3 - k)) & 1;
                o += bit;
                f = (f << 1) | bit;
            }
            f = (f << 1) | (o & 1);
        }
    }

    /* 4 column parity bits */
    for(uint8_t c = 0; c < 4; c++) {
        uint8_t o = 0;
        for(uint8_t r = 0; r < 10; r++) o += (f >> (58 - r * 5 - c)) & 1;
        f = (f << 1) | (o & 1);
    }

    return f << 1; /* stop bit */
}

static void em_build(App* a) {
    uint64_t f = enc(a->id);

    for(uint8_t b = 0; b < BITS; b++) {
        for(uint8_t h = 0; h < 2; h++) {
            uint8_t i = b * 2 + h;
            a->dur[i] = 31;
            a->pulse[i] = (((f >> (63 - b)) & 1) != h) ? 16 : 0;
        }
    }
}

static void rfid_cb(bool half, void* ctx) {
    UNUSED(half);
    UNUSED(ctx);
}

/* ---------- worker-owned HAL session ---------- */

static void session_start_rfid(App* a) {
    /* furi_hal_rfid is already initialized by firmware at boot. */
    furi_hal_rfid_tim_emulate_dma_stop();
    em_build(a);
    furi_hal_rfid_tim_emulate_dma_start(a->dur, a->pulse, PER, rfid_cb, a);
}

static void session_stop_rfid(App* a) {
    UNUSED(a);
    furi_hal_rfid_tim_emulate_dma_stop();
    furi_hal_rfid_pins_reset();
}

#if USE_NFC
#include <furi_hal_nfc.h>

static void session_start_nfc(App* a) {
    static const uint8_t atqa[2] = {0x04, 0x00};
    furi_hal_nfc_acquire();
    furi_hal_nfc_set_mode(FuriHalNfcModeListener, FuriHalNfcTechIso14443a);
    furi_hal_nfc_iso14443a_listener_set_col_res_data(a->uid, 4, (uint8_t*)atqa, 0x08);
    furi_hal_nfc_listener_idle();
    furi_hal_nfc_listener_enable_rx();
}

static void session_stop_nfc(App* a) {
    UNUSED(a);
    furi_hal_nfc_listener_sleep();
    furi_hal_nfc_release();
}
#endif

/* ---------- key stepping (worker thread only) ---------- */

static void do_step(App* a) {
    if(a->mode == ModeRfid) {
        if(a->kind == KKeys) {
            a->idx = (a->idx + 1) % KEYS_COUNT;
            memcpy(a->id, keys[a->idx].id, 5);
        } else {
            for(int8_t i = 4; i >= 0; i--)
                if(++a->id[i]) break;
        }
        session_start_rfid(a);
    }
#if USE_NFC
    else {
        if(a->kind == KKeys) {
            a->idx = (a->idx + 1) % KEYS_COUNT;
            memcpy(a->uid, keys[a->idx].id, 4);
        } else {
            for(int8_t i = 3; i >= 0; i--)
                if(++a->uid[i]) break;
        }
        session_start_nfc(a);
    }
#endif
    a->cnt++;
}

static int32_t worker(void* ctx) {
    App* a = ctx;

    if(a->mode == ModeRfid) {
        session_start_rfid(a);
    }
#if USE_NFC
    else {
        session_start_nfc(a);
    }
#endif

    furi_delay_ms(300);

    uint32_t ui_div = 0;

    while(a->run && !a->stop_req) {
        uint32_t w = 50;

        if(a->auto_step) {
            w = spd_ms[a->spd];
            do_step(a);

            /* Throttle UI: redraw every 8 steps, not every step. */
            if((ui_div++ & 7) == 0) view_port_update(a->vp);
        } else if(a->step_req) {
            a->step_req = false;
            do_step(a);
            view_port_update(a->vp);
        }

        furi_thread_flags_wait(1, FuriFlagWaitAny, w);
    }

    if(a->mode == ModeRfid) {
        session_stop_rfid(a);
    }
#if USE_NFC
    else {
        session_stop_nfc(a);
    }
#endif
    return 0;
}

/* ---------- UI ---------- */

static void draw(Canvas* c, void* ctx) {
    App* a = ctx;
    char s[32];

    furi_mutex_acquire(a->mtx, FuriWaitForever);

    canvas_set_color(c, ColorWhite);
    canvas_draw_box(c, 0, 0, 128, 64);

    /* header */
    canvas_set_color(c, ColorBlack);
    canvas_draw_box(c, 0, 0, 128, 12);
    canvas_set_color(c, ColorWhite);
    canvas_set_font(c, FontSecondary);
    canvas_draw_str(c, 3, 10, "DOMOFON");
    canvas_set_color(c, ColorBlack);

    if(a->sc == ScMenu) {
        const char* it[4] = {"RFID keys", "RFID brute", "NFC keys", "NFC brute"};

        for(uint8_t i = 0; i < 4; i++) {
            uint8_t y = 22 + i * 10;

            if(i == a->cur) {
                canvas_draw_box(c, 2, y - 7, 124, 10);
                canvas_set_color(c, ColorWhite);
                canvas_draw_str(c, 6, y, it[i]);
                canvas_set_color(c, ColorBlack);
            } else {
                canvas_draw_str(c, 6, y, it[i]);
            }
        }
#if !USE_NFC
        canvas_draw_str_aligned(c, 64, 62, AlignCenter, AlignBottom, "NFC off");
#else
        canvas_draw_str_aligned(c, 125, 62, AlignRight, AlignBottom, "NFC on");
#endif
        furi_mutex_release(a->mtx);
        return;
    }

    /* work screen */
    canvas_set_font(c, FontSecondary);
    canvas_draw_str(c, 3, 22, (a->kind == KKeys) ? keys[a->idx].name : "brute");
    canvas_draw_str_aligned(c, 125, 22, AlignRight, AlignBottom, spd_lbl[a->spd]);

    canvas_set_font(c, FontPrimary);
    if(a->mode == ModeRfid) {
        snprintf(s, sizeof(s), "%02X%02X%02X%02X%02X", a->id[0], a->id[1], a->id[2], a->id[3], a->id[4]);
    } else {
        snprintf(s, sizeof(s), "%02X%02X%02X%02X", a->uid[0], a->uid[1], a->uid[2], a->uid[3]);
    }
    canvas_draw_str_aligned(c, 64, 38, AlignCenter, AlignBottom, s);

    uint8_t pct = (a->kind == KBrute) ? (a->mode == ModeRfid ? a->id[4] : a->uid[3])
                                       : (uint8_t)((a->idx * 255) / (KEYS_COUNT - 1));
    canvas_draw_frame(c, 3, 42, 122, 6);
    if(pct) canvas_draw_box(c, 4, 43, (uint8_t)((120 * pct) / 255), 4);

    canvas_set_font(c, FontSecondary);
    snprintf(s, sizeof(s), "try %lu", (unsigned long)a->cnt);
    canvas_draw_str(c, 3, 56, s);
    canvas_draw_str(c, 3, 62, a->auto_step ? "OK:pause" : "OK:step");
    canvas_draw_str_aligned(c, 125, 62, AlignRight, AlignBottom, "BACK");

    furi_mutex_release(a->mtx);
}

/* ---------- control (GUI thread) ---------- */

static void session_stop(App* a) {
    if(!a->run) return;
    a->stop_req = true;
    a->run = false;
    furi_thread_flags_set(furi_thread_get_id(a->th), 1);
    furi_thread_join(a->th);
    furi_thread_free(a->th);
    a->th = NULL;
    notification_message(a->nt, &sequence_blink_stop);
}

static void session_begin(App* a, Mode mode, Kind kind) {
    a->cnt = 0;
    a->idx = 0;
    a->mode = mode;
    a->kind = kind;
    a->auto_step = true;
    a->stop_req = false;

    if(kind == KKeys) {
        memcpy(a->id, keys[0].id, 5);
        memcpy(a->uid, keys[0].id, 4);
    } else {
        memset(a->id, 0, 5);
        memset(a->uid, 0, 4);
    }

    a->run = true;
    a->th = furi_thread_alloc_ex("DomofonEmul", 4096, worker, a);
    furi_thread_start(a->th);
    notification_message(a->nt, &sequence_blink_start_blue);
}

static void input(InputEvent* e, void* ctx) {
    App* a = ctx;

    if(e->type != InputTypeShort && e->type != InputTypeRepeat) return;

    furi_mutex_acquire(a->mtx, FuriWaitForever);

    if(a->sc == ScMenu) {
        if(e->key == InputKeyUp) {
            a->cur = (a->cur + 3) % 4;
        } else if(e->key == InputKeyDown) {
            a->cur = (a->cur + 1) % 4;
        } else if(e->key == InputKeyOk) {
#if !USE_NFC
            /* NFC disabled at compile time - keep selection on RFID items */
            if(a->cur > 1) a->cur = 0;
#endif
            Mode mode = (a->cur < 2) ? ModeRfid : ModeNfc;
            Kind kind = (a->cur % 2) ? KBrute : KKeys;
            a->sc = ScWork;
            furi_mutex_release(a->mtx);
            session_begin(a, mode, kind);
            view_port_update(a->vp);
            return;
        } else if(e->key == InputKeyBack) {
            a->quit = true;
        }
    } else {
        if(e->key == InputKeyBack) {
            furi_mutex_release(a->mtx);
            session_stop(a);
            a->sc = ScMenu;
            view_port_update(a->vp);
            return;
        } else if(e->key == InputKeyOk) {
            a->auto_step = !a->auto_step;
            if(!a->auto_step) a->step_req = true; /* worker performs the step */
        } else if(e->key == InputKeyUp) {
            a->spd = (a->spd + 1) % SPEEDS;
        } else if(e->key == InputKeyDown) {
            a->spd = (a->spd + SPEEDS - 1) % SPEEDS;
        }
    }

    furi_mutex_release(a->mtx);
    view_port_update(a->vp);
}

/* ---------- entry ---------- */

int32_t domofon_app(void* p) {
    UNUSED(p);

    App* a = malloc(sizeof(App));
    if(!a) return -1;
    memset(a, 0, sizeof(App));

    a->mtx = furi_mutex_alloc(FuriMutexTypeNormal);
    a->nt = furi_record_open(RECORD_NOTIFICATION);
    a->sc = ScMenu;
    a->spd = 2;

    a->vp = view_port_alloc();
    view_port_draw_callback_set(a->vp, draw, a);
    view_port_input_callback_set(a->vp, input, a);

    a->gui = furi_record_open(RECORD_GUI);
    gui_add_view_port(a->gui, a->vp, GuiLayerFullscreen);

    while(!a->quit) furi_delay_ms(50);

    session_stop(a);
    gui_remove_view_port(a->gui, a->vp);
    view_port_free(a->vp);
    furi_record_close(RECORD_GUI);
    furi_record_close(RECORD_NOTIFICATION);
    furi_mutex_free(a->mtx);
    free(a);
    return 0;
}

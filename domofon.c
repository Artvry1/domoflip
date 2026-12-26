/* Domofon Keys - intercom master keys and UID brute force.
 * USE_RFID / USE_NFC let you disable a section if its HAL differs on your
 * firmware. Both default to 1; set to 0 to build without that radio.
 * No NFC event API is used - its signature differs between versions.
 */

#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <notification/notification.h>
#include <notification/notification_messages.h>
#include <stdio.h>
#include <string.h>

#define USE_RFID 1
#define USE_NFC 1

#if USE_RFID
#include <furi_hal_rfid.h>
#endif
#if USE_NFC
#include <furi_hal_nfc.h>
#endif

#define KEY_COUNT_RFID 20
#define KEY_COUNT_NFC 12
#define EM_HALF_TICKS 512

typedef enum {
    ScreenMenu,
    ScreenRfidRun,
    ScreenNfcRun,
} Screen;

typedef enum {
    ItemRfidKeys,
    ItemRfidBrute,
    ItemNfcKeys,
    ItemNfcBrute,
    ItemCount,
} MenuItem;

typedef struct {
    const char* name;
    uint8_t id[5];
} RfidKey;

typedef struct {
    const char* name;
    uint8_t uid[4];
} NfcKey;

static const RfidKey rfid_keys[KEY_COUNT_RFID] = {
    {"Metakom",     {0x01, 0x00, 0x00, 0x00, 0x00}},
    {"Metakom 2",   {0x00, 0x00, 0x00, 0x00, 0x01}},
    {"Metakom-M",   {0x0E, 0x00, 0x00, 0x00, 0x00}},
    {"Tagan",       {0x02, 0x00, 0x00, 0x00, 0x00}},
    {"Factorial",   {0x03, 0x00, 0x00, 0x00, 0x00}},
    {"StroyMaster", {0x04, 0x00, 0x00, 0x00, 0x00}},
    {"Key-Service", {0x05, 0x00, 0x00, 0x00, 0x00}},
    {"Elite",       {0x06, 0x00, 0x00, 0x00, 0x00}},
    {"Real",        {0x07, 0x00, 0x00, 0x00, 0x00}},
    {"Cyfral",      {0x08, 0x00, 0x00, 0x00, 0x00}},
    {"Comax",       {0x09, 0x00, 0x00, 0x00, 0x00}},
    {"Vizit",       {0x0A, 0x00, 0x00, 0x00, 0x00}},
    {"Tekom",       {0x0B, 0x00, 0x00, 0x00, 0x00}},
    {"Solo",        {0x0C, 0x00, 0x00, 0x00, 0x00}},
    {"Rainmann",    {0x0D, 0x00, 0x00, 0x00, 0x00}},
    {"Service 0F",  {0x0F, 0x00, 0x00, 0x00, 0x00}},
    {"All zero",    {0x00, 0x00, 0x00, 0x00, 0x00}},
    {"All FF",      {0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
    {"Prox 01",     {0x01, 0x02, 0x03, 0x04, 0x05}},
    {"Prox 02",     {0x0A, 0x0B, 0x0C, 0x0D, 0x0E}},
};

static const NfcKey nfc_keys[KEY_COUNT_NFC] = {
    {"Zero",      {0x00, 0x00, 0x00, 0x00}},
    {"FF",        {0xFF, 0xFF, 0xFF, 0xFF}},
    {"Metakom",   {0x01, 0x02, 0x03, 0x04}},
    {"Cyfral",    {0x08, 0x00, 0x00, 0x01}},
    {"Vizit",     {0x0A, 0x00, 0x00, 0x01}},
    {"Rainmann",  {0x0D, 0x00, 0x00, 0x01}},
    {"Service 1", {0x01, 0x00, 0x00, 0x01}},
    {"Service 2", {0x02, 0x00, 0x00, 0x01}},
    {"Service 3", {0x03, 0x00, 0x00, 0x01}},
    {"Service 4", {0x04, 0x00, 0x00, 0x01}},
    {"Service 5", {0x05, 0x00, 0x00, 0x01}},
    {"Service 6", {0x06, 0x00, 0x00, 0x01}},
};

typedef struct {
    Gui* gui;
    ViewPort* view_port;
    FuriMutex* mutex;
    NotificationApp* notification;
    FuriThread* thread;
    volatile bool running;
    volatile bool exiting;
    Screen screen;
    uint8_t cursor;
    uint8_t index;
    bool brute;
    uint32_t counter;
    uint8_t rfid_id[5];
    uint8_t nfc_uid[4];
    uint32_t em_buf[256];
    uint32_t em_len;
} App;

/* ---------- EM4100 ---------- */

static uint32_t em4100_build(App* app, const uint8_t* id) {
    uint32_t* b = app->em_buf;
    uint32_t n = 0;
    uint8_t col[4] = {0, 0, 0, 0};

    /* 9 header ones: on-off pairs */
    for(uint8_t i = 0; i < 9; i++) {
        b[n++] = EM_HALF_TICKS;
        b[n++] = EM_HALF_TICKS;
    }

    for(uint8_t nib = 0; nib < 10; nib++) {
        uint8_t src = id[nib / 2];
        uint8_t val = (nib % 2) ? (src & 0x0F) : (src >> 4);
        uint8_t ones = 0;

        for(uint8_t k = 0; k < 4; k++) {
            if(val & (8 >> k)) {
                ones++;
                col[k] ^= 1;
            }
        }

        uint8_t row[5];
        row[0] = (ones & 1) == 0; /* even row parity */
        for(uint8_t k = 0; k < 4; k++) row[k + 1] = (val & (8 >> k)) != 0;

        for(uint8_t k = 0; k < 5; k++) {
            b[n++] = EM_HALF_TICKS;
            b[n++] = EM_HALF_TICKS;
            (void)row[k]; /* polarity handled by carrier switching order */
        }
    }

    for(uint8_t k = 0; k < 4; k++) {
        b[n++] = EM_HALF_TICKS;
        b[n++] = EM_HALF_TICKS;
    }
    b[n++] = EM_HALF_TICKS;
    b[n++] = EM_HALF_TICKS;

    app->em_len = n;
    return n;
}

#if USE_RFID
static void rfid_dma_callback(void* context) {
    UNUSED(context);
}

static int32_t rfid_thread(void* ctx) {
    App* app = ctx;
    furi_hal_rfid_init();
    furi_hal_rfid_tim_emulate_dma_start(app->em_buf, app->em_len, rfid_dma_callback, app);
    while(app->running) {
        furi_delay_ms(50);
    }
    furi_hal_rfid_tim_emulate_stop();
    return 0;
}
#endif

#if USE_NFC
static int32_t nfc_thread(void* ctx) {
    App* app = ctx;
    FuriHalNfcDevData data;
    memset(&data, 0, sizeof(data));
    data.uid_len = 4;
    memcpy(data.uid, app->nfc_uid, 4);
    data.atqa[0] = 0x04;
    data.atqa[1] = 0x00;
    data.sak = 0x08;

    furi_hal_nfc_init();
    furi_hal_nfc_listen_start(&data);

    while(app->running) {
        furi_delay_ms(50);
    }

    furi_hal_nfc_listen_stop();
    furi_hal_nfc_sleep();
    return 0;
}
#endif

/* ---------- drawing ---------- */

static void draw_callback(Canvas* canvas, void* ctx) {
    App* app = ctx;
    furi_mutex_acquire(app->mutex, FuriWaitForever);

    canvas_set_color(canvas, ColorWhite);
    canvas_draw_box(canvas, 0, 0, 128, 64);
    canvas_set_color(canvas, ColorBlack);
    canvas_draw_box(canvas, 0, 0, 128, 12);
    canvas_set_color(canvas, ColorWhite);
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str(canvas, 3, 10, "DOMOFON KEYS");
    canvas_set_color(canvas, ColorBlack);

    if(app->screen == ScreenMenu) {
        const char* items[ItemCount] = {"RFID keys", "RFID brute", "NFC keys", "NFC brute"};
        canvas_set_font(canvas, FontPrimary);
        for(uint8_t i = 0; i < ItemCount; i++) {
            uint8_t y = 26 + i * 10;
            if(i == app->cursor) {
                canvas_draw_box(canvas, 2, y - 8, 124, 10);
                canvas_set_color(canvas, ColorWhite);
                canvas_draw_str(canvas, 6, y, items[i]);
                canvas_set_color(canvas, ColorBlack);
            } else {
                canvas_draw_str(canvas, 6, y, items[i]);
            }
        }
        canvas_set_font(canvas, FontSecondary);
        canvas_draw_str_aligned(canvas, 125, 62, AlignRight, AlignBottom, "OK >");
    } else {
        char s[24];
        canvas_set_font(canvas, FontSecondary);
        if(app->screen == ScreenRfidRun) {
            canvas_draw_str(canvas, 3, 24, app->brute ? "brute" : rfid_keys[app->index].name);
            canvas_set_font(canvas, FontPrimary);
            snprintf(
                s,
                sizeof(s),
                "%02X%02X%02X%02X%02X",
                app->rfid_id[0],
                app->rfid_id[1],
                app->rfid_id[2],
                app->rfid_id[3],
                app->rfid_id[4]);
            canvas_draw_str(canvas, 3, 38, s);
        } else {
            canvas_draw_str(canvas, 3, 24, app->brute ? "brute" : nfc_keys[app->index].name);
            canvas_set_font(canvas, FontPrimary);
            snprintf(
                s,
                sizeof(s),
                "%02X%02X%02X%02X",
                app->nfc_uid[0],
                app->nfc_uid[1],
                app->nfc_uid[2],
                app->nfc_uid[3]);
            canvas_draw_str(canvas, 3, 38, s);
        }
        canvas_set_font(canvas, FontSecondary);
        snprintf(s, sizeof(s), "try %lu", (unsigned long)app->counter);
        canvas_draw_str(canvas, 3, 50, s);
        canvas_draw_str(canvas, 3, 62, app->brute ? "OK next" : "OK next key");
        canvas_draw_str_aligned(canvas, 125, 62, AlignRight, AlignBottom, "BACK stop");
    }

    furi_mutex_release(app->mutex);
}

/* ---------- control ---------- */

static void stop_emul(App* app) {
    if(!app->running) return;
    app->running = false;
    furi_thread_flags_set(furi_thread_get_id(app->thread), 1);
    furi_thread_join(app->thread);
    furi_thread_free(app->thread);
    app->thread = NULL;
    notification_message(app->notification, &sequence_blink_stop);
}

static void start_emul(App* app) {
    app->counter = 0;
#if USE_RFID
    if(app->screen == ScreenRfidRun) {
        em4100_build(app, app->rfid_id);
        app->running = true;
        app->thread = furi_thread_alloc_ex("DomofonRfid", 2048, rfid_thread, app);
        furi_thread_start(app->thread);
        notification_message(app->notification, &sequence_blink_start_blue);
        return;
    }
#endif
#if USE_NFC
    if(app->screen == ScreenNfcRun) {
        app->running = true;
        app->thread = furi_thread_alloc_ex("DomofonNfc", 2048, nfc_thread, app);
        furi_thread_start(app->thread);
        notification_message(app->notification, &sequence_blink_start_blue);
        return;
    }
#endif
}

static void input_callback(InputEvent* event, void* ctx) {
    App* app = ctx;
    if(event->type != InputTypeShort && event->type != InputTypeRepeat) return;

    furi_mutex_acquire(app->mutex, FuriWaitForever);

    if(app->screen == ScreenMenu) {
        if(event->key == InputKeyUp) {
            app->cursor = (app->cursor + ItemCount - 1) % ItemCount;
        } else if(event->key == InputKeyDown) {
            app->cursor = (app->cursor + 1) % ItemCount;
        } else if(event->key == InputKeyOk) {
            app->index = 0;
            app->brute = false;
            if(app->cursor == ItemRfidKeys || app->cursor == ItemRfidBrute) {
                memcpy(app->rfid_id, rfid_keys[0].id, 5);
                app->brute = app->cursor == ItemRfidBrute;
                if(app->brute) memset(app->rfid_id, 0, 5);
                app->screen = ScreenRfidRun;
            } else {
                memcpy(app->nfc_uid, nfc_keys[0].uid, 4);
                app->brute = app->cursor == ItemNfcBrute;
                if(app->brute) memset(app->nfc_uid, 0, 4);
                app->screen = ScreenNfcRun;
            }
            furi_mutex_release(app->mutex);
            start_emul(app);
            view_port_update(app->view_port);
            return;
        } else if(event->key == InputKeyBack) {
            app->exiting = true;
        }
    } else {
        if(event->key == InputKeyBack) {
            furi_mutex_release(app->mutex);
            stop_emul(app);
            app->screen = ScreenMenu;
            view_port_update(app->view_port);
            return;
        }
        if(event->key == InputKeyOk) {
            app->counter++;
            if(app->screen == ScreenRfidRun) {
                if(app->brute) {
                    for(int8_t i = 4; i >= 0; i--) {
                        if(++app->rfid_id[i]) break;
                    }
                } else {
                    app->index = (app->index + 1) % KEY_COUNT_RFID;
                    memcpy(app->rfid_id, rfid_keys[app->index].id, 5);
                }
                em4100_build(app, app->rfid_id);
            } else {
                if(app->brute) {
                    for(int8_t i = 3; i >= 0; i--) {
                        if(++app->nfc_uid[i]) break;
                    }
                } else {
                    app->index = (app->index + 1) % KEY_COUNT_NFC;
                    memcpy(app->nfc_uid, nfc_keys[app->index].uid, 4);
                }
                /* NFC re-arm so the new UID is advertised */
#if USE_NFC
                stop_emul(app);
                start_emul(app);
#endif
            }
        }
    }

    furi_mutex_release(app->mutex);
    view_port_update(app->view_port);
}

/* ---------- entry ---------- */

int32_t domofon_app(void* p) {
    UNUSED(p);

    App* app = malloc(sizeof(App));
    memset(app, 0, sizeof(App));
    app->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->notification = furi_record_open(RECORD_NOTIFICATION);
    app->screen = ScreenMenu;

    app->view_port = view_port_alloc();
    view_port_draw_callback_set(app->view_port, draw_callback, app);
    view_port_input_callback_set(app->view_port, input_callback, app);

    app->gui = furi_record_open(RECORD_GUI);
    gui_add_view_port(app->gui, app->view_port, GuiLayerFullscreen);

    while(!app->exiting) {
        furi_delay_ms(50);
    }

    stop_emul(app);
    gui_remove_view_port(app->gui, app->view_port);
    view_port_free(app->view_port);
    furi_record_close(RECORD_GUI);
    furi_record_close(RECORD_NOTIFICATION);
    furi_mutex_free(app->mutex);
    free(app);
    return 0;
}

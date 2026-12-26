// Test Fixture: Safe against C-SEC-054 (SPDM/AES-GCM Encrypted Bus, HMAC-SHA256 Auth, Anti-Replay & Tamper Scrubbing)
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

#define MAX_BUS_FRAME 256U
#define TPMA_SESSION_ENCRYPT 0x00000040U
#define ROT_TAMPER_STS 0x00000001U
#define ROT_CMD_UNLOCK 0x55U

struct spi_device {
    uint32_t chip_select;
    uint32_t max_speed_hz;
};

struct spi_transfer {
    const void *tx_buf;
    void *rx_buf;
    size_t len;
};

struct spi_message {
    struct spi_transfer *xfer;
    size_t num_transfers;
};

struct i3c_device {
    uint8_t dyn_addr;
};

struct i3c_priv_xfer {
    uint8_t rnw;
    uint16_t len;
    void *data;
};

struct rot_bus_frame {
    uint32_t seq_num;
    uint32_t cmd_id;
    size_t payload_len;
    uint8_t payload[MAX_BUS_FRAME];
    uint8_t hmac_tag[32];
};

extern int spi_sync(struct spi_device *spi, struct spi_message *msg);
extern int i3c_device_do_priv_xfers(struct i3c_device *dev, struct i3c_priv_xfer *xfers, int nxfers);
extern int rot_recv_frame(struct spi_device *spi, struct rot_bus_frame *frame);
extern int rot_dispatch_cmd(uint32_t cmd_id, const uint8_t *payload, size_t len);
extern int rot_unlock(uint32_t unlock_flags);
extern int spi_dma_transfer(struct spi_device *spi, void *dma_buf, size_t len);
extern void process_rot_payload(const uint8_t *payload, size_t len);
extern int aes_gcm_encrypt(const uint8_t *aes_key, const uint8_t *iv, const uint8_t *pt, size_t pt_len, uint8_t *ct, uint8_t *tag);
extern int spdm_secured_message(uint32_t session_id, const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t *out_len);
extern int hmac_verify(const uint8_t *mac_key, size_t key_len, const uint8_t *data, size_t data_len, const uint8_t *expected_mac);
extern uint32_t rot_read_status_reg(uint32_t reg_id);
extern void memzero_explicit(void *ptr, size_t len);
#ifndef __STDC_LIB_EXT1__
extern int memset_s(void *dest, size_t destsz, int ch, size_t count);
#endif

// 1. Safe encrypted SPI transfer with SPDM secured session, AES-GCM, tamper guard, and scrubbing
int rot_send_spdm_spi_safe(
    struct spi_device *spi,
    const uint8_t *plain_blob,
    size_t blob_len,
    uint32_t session_id,
    uint32_t session_attrs,
    const uint8_t *aes_key,
    const uint8_t *iv
) {
    if (!spi || !plain_blob || !aes_key || !iv || blob_len == 0U || blob_len > MAX_BUS_FRAME) {
        return -1;
    }
    uint32_t enc_flag = session_attrs & TPMA_SESSION_ENCRYPT;
    if (enc_flag == 0U) {
        return -2;
    }
    uint32_t tamper_sts = rot_read_status_reg(ROT_TAMPER_STS) & ROT_TAMPER_STS;
    if (tamper_sts != 0U) {
        return -3;
    }

    uint8_t ciphertext[MAX_BUS_FRAME];
    uint8_t gcm_tag[16];
    uint8_t spdm_frame[MAX_BUS_FRAME + 32U];
    size_t spdm_len = sizeof(spdm_frame);

    int rc = aes_gcm_encrypt(aes_key, iv, plain_blob, blob_len, ciphertext, gcm_tag);
    if (rc < 0) {
        memset_s(ciphertext, sizeof(ciphertext), 0, sizeof(ciphertext));
        memzero_explicit(gcm_tag, sizeof(gcm_tag));
        return rc;
    }

    rc = spdm_secured_message(session_id, ciphertext, blob_len, spdm_frame, &spdm_len);
    if (rc < 0) {
        memset_s(ciphertext, sizeof(ciphertext), 0, sizeof(ciphertext));
        memset_s(spdm_frame, sizeof(spdm_frame), 0, sizeof(spdm_frame));
        memzero_explicit(gcm_tag, sizeof(gcm_tag));
        return rc;
    }

    struct spi_transfer xfer;
    struct spi_message msg;
    memset(&xfer, 0, sizeof(xfer));
    xfer.tx_buf = spdm_frame;
    xfer.len = spdm_len;
    msg.xfer = &xfer;
    msg.num_transfers = 1;

    rc = spi_sync(spi, &msg);
    memset_s(ciphertext, sizeof(ciphertext), 0, sizeof(ciphertext));
    memset_s(spdm_frame, sizeof(spdm_frame), 0, sizeof(spdm_frame));
    memzero_explicit(gcm_tag, sizeof(gcm_tag));
    if (rc < 0) {
        return rc;
    }
    uint32_t tamper_post = rot_read_status_reg(ROT_TAMPER_STS) & ROT_TAMPER_STS;
    if (tamper_post != 0U) {
        return -4;
    }
    return 0;
}

// 2. Safe encrypted I3C transfer with SPDM session and tamper validation
int rot_send_spdm_i3c_safe(
    struct i3c_device *i3c_dev,
    const uint8_t *plain_blob,
    size_t blob_len,
    uint32_t session_id,
    uint32_t session_attrs,
    const uint8_t *aes_key,
    const uint8_t *iv
) {
    if (!i3c_dev || !plain_blob || !aes_key || !iv || blob_len == 0U || blob_len > MAX_BUS_FRAME) {
        return -1;
    }
    uint32_t enc_flag = session_attrs & TPMA_SESSION_ENCRYPT;
    if (enc_flag == 0U) {
        return -2;
    }
    uint32_t tamper_sts = rot_read_status_reg(ROT_TAMPER_STS) & ROT_TAMPER_STS;
    if (tamper_sts != 0U) {
        return -3;
    }

    uint8_t ciphertext[MAX_BUS_FRAME];
    uint8_t gcm_tag[16];
    uint8_t spdm_frame[MAX_BUS_FRAME + 32U];
    size_t spdm_len = sizeof(spdm_frame);

    int rc = aes_gcm_encrypt(aes_key, iv, plain_blob, blob_len, ciphertext, gcm_tag);
    if (rc < 0) {
        memset_s(ciphertext, sizeof(ciphertext), 0, sizeof(ciphertext));
        memzero_explicit(gcm_tag, sizeof(gcm_tag));
        return rc;
    }

    rc = spdm_secured_message(session_id, ciphertext, blob_len, spdm_frame, &spdm_len);
    if (rc < 0 || spdm_len > 65535U) {
        memset_s(ciphertext, sizeof(ciphertext), 0, sizeof(ciphertext));
        memset_s(spdm_frame, sizeof(spdm_frame), 0, sizeof(spdm_frame));
        memzero_explicit(gcm_tag, sizeof(gcm_tag));
        return (rc < 0) ? rc : -4;
    }

    struct i3c_priv_xfer xfer;
    memset(&xfer, 0, sizeof(xfer));
    xfer.rnw = 0;
    xfer.len = (uint16_t)spdm_len;
    xfer.data = spdm_frame;

    rc = i3c_device_do_priv_xfers(i3c_dev, &xfer, 1);
    memset_s(ciphertext, sizeof(ciphertext), 0, sizeof(ciphertext));
    memset_s(spdm_frame, sizeof(spdm_frame), 0, sizeof(spdm_frame));
    memzero_explicit(gcm_tag, sizeof(gcm_tag));
    if (rc < 0) {
        return rc;
    }
    return 0;
}

// 3. Safe SPI frame ingestion with frame length bounds, HMAC-SHA256 verification, and zeroization
int rot_ingest_frame_safe(
    struct spi_device *spi,
    struct rot_bus_frame *frame,
    const uint8_t *mac_buf,
    size_t mac_len
) {
    if (!spi || !frame || !mac_buf || mac_len == 0U) {
        return -1;
    }
    if ((rot_read_status_reg(ROT_TAMPER_STS) & ROT_TAMPER_STS) != 0U) {
        return -2;
    }

    int rc = rot_recv_frame(spi, frame);
    if (rc < 0) {
        return rc;
    }

    if (frame->payload_len == 0U || frame->payload_len > MAX_BUS_FRAME) {
        memset_s(frame->payload, sizeof(frame->payload), 0, sizeof(frame->payload));
        return -3;
    }

    if (hmac_verify(mac_buf, mac_len, frame->payload, frame->payload_len, frame->hmac_tag) != 0) {
        memset_s(frame->payload, sizeof(frame->payload), 0, sizeof(frame->payload));
        return -4;
    }

    process_rot_payload(frame->payload, frame->payload_len);
    memset_s(frame->payload, sizeof(frame->payload), 0, sizeof(frame->payload));
    return 0;
}

// 4. Safe privileged command dispatch with HMAC verification, monotonic anti-replay, and tamper checks
int rot_dispatch_cmd_safe(
    const struct rot_bus_frame *frame,
    uint32_t *last_seq,
    const uint8_t *mac_buf,
    size_t mac_len
) {
    if (!frame || !last_seq || !mac_buf || frame->payload_len == 0U || frame->payload_len > MAX_BUS_FRAME) {
        return -1;
    }
    if ((rot_read_status_reg(ROT_TAMPER_STS) & ROT_TAMPER_STS) != 0U) {
        return -2;
    }
    if (hmac_verify(mac_buf, mac_len, frame->payload, frame->payload_len, frame->hmac_tag) != 0) {
        return -3;
    }
    if (frame->seq_num <= *last_seq) {
        return -4;
    }
    *last_seq = frame->seq_num;

    int rc = rot_dispatch_cmd(frame->cmd_id, frame->payload, frame->payload_len);
    if (rc < 0) {
        return rc;
    }
    if (frame->cmd_id == ROT_CMD_UNLOCK) {
        rc = rot_unlock(frame->cmd_id);
        if (rc < 0) {
            return rc;
        }
    }
    return 0;
}

// 5. Safe DMA bus transfer with TPMA_SESSION_ENCRYPT check, ROT_TAMPER_STS check, rc check, and memset_s
int rot_dma_xfer_safe(
    struct spi_device *spi,
    const uint8_t *encrypted_blob,
    size_t len,
    uint32_t session_attrs
) {
    if (!spi || !encrypted_blob || len == 0U || len > MAX_BUS_FRAME) {
        return -1;
    }
    uint32_t enc_flag = session_attrs & TPMA_SESSION_ENCRYPT;
    if (enc_flag == 0U) {
        return -2;
    }
    uint32_t tamper_sts = rot_read_status_reg(ROT_TAMPER_STS) & ROT_TAMPER_STS;
    if (tamper_sts != 0U) {
        return -3;
    }

    uint8_t dma_buf[MAX_BUS_FRAME];
    if (len > sizeof(dma_buf)) {
        return -4;
    }
    memcpy(dma_buf, encrypted_blob, len);

    int rc = spi_dma_transfer(spi, dma_buf, len);
    memset_s(dma_buf, sizeof(dma_buf), 0, sizeof(dma_buf));
    memzero_explicit(dma_buf, sizeof(dma_buf));

    if (rc < 0) {
        return rc;
    }
    if ((rot_read_status_reg(ROT_TAMPER_STS) & ROT_TAMPER_STS) != 0U) {
        return -5;
    }
    return 0;
}

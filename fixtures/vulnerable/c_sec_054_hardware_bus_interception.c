// Test Fixture: Vulnerable to C-SEC-054 (Hardware Root-of-Trust Bus Interception, Unauthenticated Frames & Tamper Bypass)
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

#define MAX_BUS_FRAME 256U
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
extern int spi_rx(struct spi_device *spi, uint8_t *rx_buf, size_t rx_len);
extern int rot_dispatch_cmd(uint32_t cmd_id, const uint8_t *payload, size_t len);
extern int rot_unlock(uint32_t unlock_flags);
extern int spi_dma_transfer(struct spi_device *spi, void *dma_buf, size_t len);
extern void process_rot_payload(const uint8_t *payload, size_t len);

// 1. Unencrypted SPI & I3C bus transfers exposing unsealed secret and signing key
int rot_transfer_unsealed_secret_spi(struct spi_device *spi, const uint8_t *unsealed_secret, size_t secret_len) {
    struct spi_transfer xfer;
    struct spi_message msg;
    memset(&xfer, 0, sizeof(xfer));
    xfer.tx_buf = unsealed_secret;
    xfer.len = secret_len;
    msg.xfer = &xfer;
    msg.num_transfers = 1;

    // Vulnerable: Sending plaintext unsealed_secret over SPI without AES-GCM or TPMA_SESSION_ENCRYPT
    int rc = spi_sync(spi, &msg);
    if (rc < 0) {
        return rc;
    }
    return 0;
}

int rot_transfer_signing_key_i3c(struct i3c_device *i3c_dev, uint8_t *signing_key, uint16_t key_len) {
    struct i3c_priv_xfer xfer;
    memset(&xfer, 0, sizeof(xfer));
    xfer.rnw = 0;
    xfer.len = key_len;
    xfer.data = signing_key;

    // Vulnerable: Transmitting raw signing_key over I3C private transfer without bus encryption
    int rc = i3c_device_do_priv_xfers(i3c_dev, &xfer, 1);
    if (rc < 0) {
        return rc;
    }
    return 0;
}

// 2. Unauthenticated SPI frame ingestion without HMAC/AEAD tag or frame length bounds check
int rot_ingest_unauthenticated_frame(struct spi_device *spi, struct rot_bus_frame *frame) {
    int rc = rot_recv_frame(spi, frame);
    if (rc < 0) {
        return rc;
    }

    // Vulnerable: Dispatches frame payload without verifying HMAC/AEAD tag or payload_len <= MAX_BUS_FRAME
    process_rot_payload(frame->payload, frame->payload_len);
    return 0;
}

// 3. Privileged RoT command dispatch lacking monotonic sequence counter / anti-replay verification
int rot_dispatch_privileged_cmd(const struct rot_bus_frame *frame) {
    // Vulnerable: No monotonic seq_num > last_seq or nonce anti-replay verification
    int rc = rot_dispatch_cmd(frame->cmd_id, frame->payload, frame->payload_len);
    if (rc < 0) {
        return rc;
    }
    if (frame->cmd_id == ROT_CMD_UNLOCK) {
        rot_unlock(frame->cmd_id);
    }
    return 0;
}

// 4. SPI DMA transfer lacking bus error / ROT_TAMPER_STS checks and omitting memset_s zeroization
int rot_dma_bus_secret_transfer(struct spi_device *spi, const uint8_t *unsealed_secret, size_t secret_len) {
    uint8_t dma_buf[MAX_BUS_FRAME];
    if (secret_len > sizeof(dma_buf)) {
        return -1;
    }
    memcpy(dma_buf, unsealed_secret, secret_len);

    // Vulnerable: Return status ignored, ROT_TAMPER_STS unchecked, and sensitive dma_buf never zeroized
    spi_dma_transfer(spi, dma_buf, secret_len);
    return 0;
}

#include <stdint.h>

typedef struct {
    uint32_t id;
    uint8_t  payload[12];
    uint16_t crc;
} packet_t;

packet_t last_packet;
packet_t defaults = { 7, { 1, 2, 3 }, 0xBEEF };
const packet_t factory = { 1, { 0 }, 0x1234 };

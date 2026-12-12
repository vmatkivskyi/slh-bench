// State of one update attempt of the OTA demo, so that every exit cleans up the same way.
// In a header because the Arduino builder puts its generated function prototypes above any type the .ino defines.
#pragma once
#include <stdint.h>
#include "esp_ota_ops.h"
#include "esp_partition.h"

struct Attempt {
  uint8_t *sig = nullptr, *buf = nullptr;
  const esp_partition_t *part = nullptr;
  esp_ota_handle_t ota = 0;
  bool ota_open = false, written = false;
};

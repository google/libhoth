// Copyright 2025 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include "payload_status.h"

#include <stddef.h>

#include "host_cmd.h"

libhoth_error libhoth_payload_status(struct libhoth_device* dev,
                                     struct payload_status* payload_status) {
  if (payload_status == NULL) {
    return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                 LIBHOTH_ERR_INVALID_PARAMETER);
  }

  size_t rlen = 0;
  libhoth_error err = libhoth_hostcmd_exec(
      dev, HOTH_CMD_BOARD_SPECIFIC_BASE + HOTH_PRV_CMD_HOTH_PAYLOAD_STATUS, 0,
      NULL, 0, payload_status, sizeof(*payload_status), &rlen);

  if (err != HOTH_SUCCESS) {
    return err;
  }

  size_t expected_rlen = sizeof(struct payload_status_response_header) +
                         payload_status->resp_hdr.region_count *
                             sizeof(struct payload_region_state);

  if (rlen != expected_rlen) {
    return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                 LIBHOTH_ERR_FAIL);
  }

  return HOTH_SUCCESS;
}

const char* libhoth_sps_eeprom_lockdown_status_string(uint8_t st) {
  switch (st) {
    case 0:
      return "Failsafe";
    case 1:
      return "Ready";
    case 2:
      return "Immutable";
    case 3:
      return "Enabled";
    default:
      return "(unknown sps_eeprom_lockdown_status)";
  }
}

const char* libhoth_payload_validation_state_string(uint8_t s) {
  switch (s) {
    case PAYLOAD_IMAGE_INVALID:
      return "Invalid";
    case PAYLOAD_IMAGE_UNVERIFIED:
      return "Unverified";
    case PAYLOAD_IMAGE_VALID:
      return "Valid";
    case PAYLOAD_DESCRIPTOR_VALID:
      return "Descriptor Valid";
    default:
      return "(unknown payload_validation_state)";
  }
}

const char* libhoth_payload_validation_failure_reason_string(uint8_t r) {
  switch (r) {
    case PAYLOAD_VALIDATION_SUCCESS:
      return "Success";
    case PAYLOAD_VALIDATION_ERROR_RUNTIME_FAILURE:
      return "Runtime Failure";
    case PAYLOAD_VALIDATION_ERROR_UNSUPPORTED_DESCRIPTOR:
      return "Unsupported Descriptor";
    case PAYLOAD_VALIDATION_ERROR_INVALID_DESCRIPTOR:
      return "Invalid Descriptor";
    case PAYLOAD_VALIDATION_ERROR_INVALID_IMAGE_FAMILY:
      return "Invalid Image Family";
    case PAYLOAD_VALIDATION_ERROR_IMAGE_TYPE_DISALLOWED:
      return "Image Type Disallowed";
    case PAYLOAD_VALIDATION_ERROR_DENYLISTED_VERSION:
      return "Denylisted Version";
    case PAYLOAD_VALIDATION_ERROR_UNTRUSTED_KEY:
      return "Untrusted Key";
    case PAYLOAD_VALIDATION_ERROR_INVALID_SIGNATURE:
      return "Invalid Signature";
    case PAYLOAD_VALIDATION_ERROR_INVALID_HASH:
      return "Invalid Hash";
    case PAYLOAD_VALIDATION_PENDING:
      return "Validation Pending";
    case PAYLOAD_VALIDATION_ERROR_INVALID_SESSION_ID:
      return "Invalid Session ID";
    case PAYLOAD_VALIDATION_ERROR_FINGERPRINT_NOT_FOUND:
      return "Fingerprint Not Found";
    case PAYLOAD_VALIDATION_ERROR_UNSUPPORTED_FINGERPRINT_HASH_TYPE:
      return "Unsupported Fingerprint Hash Type";
    case PAYLOAD_VALIDATION_ERROR_MISSING_BOOT_HASH:
      return "Missing Boot Hash";
    case PAYLOAD_VALIDATION_ERROR_UNEXPECTED_SKIP_BOOT_VALIDATION_REGION:
      return "Unexpected Skip Boot Validation Region";
    case PAYLOAD_VALIDATION_ERROR_MULTIPLE_DESCRIPTORS_FOUND:
      return "Multiple Descriptors Found";
    case PAYLOAD_VALIDATION_ERROR_UNSIGNED_INTEGRITY_NOT_SUPPORTED:
      return "Unsigned Integrity Not Supported";
    case PAYLOAD_VALIDATION_ERROR_KEY_ROT_NO_MATCHING_KEY_OR_HASH_FOUND:
      return "Key Rotation No Matching Key or Hash Found";
    default:
      return "(unknown payload_validation_failure_reason)";
  }
}

const char* libhoth_image_type_string(uint8_t type) {
  switch (type) {
    case 0:
      return "Dev";
    case 1:
      return "Prod";
    case 2:
      return "Breakout";
    case 3:
      return "Test";
    case 4:
      return "UnsignedIntegrity";
    case 255:
      return "Unspecified";
    default:
      return "(unknown image_type)";
  }
}

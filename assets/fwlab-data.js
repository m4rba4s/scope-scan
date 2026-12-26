'use strict';

// Real measured QEMU/OVMF/TPM 2.0 telemetry captured from m4rba4s/fwlab (S0-S5c).
(function (root) {
  const DATA = {
  "meta": {
    "edk2_tag": "edk2-stable202611",
    "uefitool_tag": "A78",
    "qemu_version": "11.1.4",
    "swtpm_version": "0.10.2",
    "kernel": "7.3.11-300.fc45.x86_64",
    "repo_url": "https://github.com/m4rba4s/fwlab",
    "empty_dbx_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  },
  "baseline": {
    "module_count": 124,
    "variable_count": 28,
    "secure_boot": 1,
    "setup_mode": 0,
    "images": {
      "OVMF_CODE.fd": "9f30318e0b96522caa9cbdb086c2f75c9f2b8a6339f83b8bcc9e6657d9674fb7",
      "OVMF_VARS.fd": "fd1cebfc8b25c274641498d0e432534b116fb93c908a3c0d0128e96d494ad577",
      "esp.img": "a7350eef67cb40092b6def094e770d07d834160e468c44a2b553681b80bee381"
    },
    "pcr_sha256": {
      "0": "71cb19fce3c6a108939413150741ff12d2668b30ae880b196f4ecbf9f66d340c",
      "1": "707585650c805a9d783f1be769469972946e24b806f6fc35ed48acf9f43e0430",
      "2": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
      "3": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
      "4": "1f76c6e85dd1816e89839757e73559e8f3de019dee4849d75c25ddc3aa7f97f4",
      "5": "1454eec127c3e83290244ac00cf02e8b5327657b600e8e6059e1c55e069ac526",
      "6": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
      "7": "ddc16fcddeb924b075fffeafd7c62904785ae8fa22304f22a5943ea997b8bc2a"
    },
    "events_pcr0_7": [
      {
        "n": 0,
        "pcr": 0,
        "type": "EV_NO_ACTION",
        "sha256": ""
      },
      {
        "n": 1,
        "pcr": 0,
        "type": "EV_S_CRTM_VERSION",
        "sha256": "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"
      },
      {
        "n": 2,
        "pcr": 0,
        "type": "EV_EFI_PLATFORM_FIRMWARE_BLOB",
        "sha256": "5424b47640923cb36a0286cdd789dbe3acd9b34089b4cbd05a9851fa22f9d059"
      },
      {
        "n": 3,
        "pcr": 0,
        "type": "EV_EFI_PLATFORM_FIRMWARE_BLOB",
        "sha256": "445a5047c1caa789f4716cfc080cacb5d2a96f85bde1c78f8adec96010dc7c4d"
      },
      {
        "n": 4,
        "pcr": 7,
        "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
        "sha256": "ccfc4bb32888a345bc8aeadaba552b627d99348c767681ab3141f5b01e40a40e"
      },
      {
        "n": 5,
        "pcr": 7,
        "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
        "sha256": "6297dba6b2408f5d1ce7cc97e0da7d97f1be11d6cd4f6c47fbb7547ebce50626"
      },
      {
        "n": 6,
        "pcr": 7,
        "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
        "sha256": "47f53fd7ff9918965003b493a9baa0f0d7580768e2e14895d55bb2e035331005"
      },
      {
        "n": 7,
        "pcr": 7,
        "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
        "sha256": "629748295256925daebe4ab8b9e95d2e1ccd036312b3c35042ef0bb7c91bb24f"
      },
      {
        "n": 8,
        "pcr": 7,
        "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
        "sha256": "1963d580fcc0cede165e23837b55335eebe18750c0b795883386026ea071e3c6"
      },
      {
        "n": 9,
        "pcr": 7,
        "type": "EV_SEPARATOR",
        "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
      },
      {
        "n": 10,
        "pcr": 1,
        "type": "EV_PLATFORM_CONFIG_FLAGS",
        "sha256": "4f61b2cafb0e5eb341c8b8069bbf511a5973d0e9dae4f2afa57fdc84c3ebd7aa"
      },
      {
        "n": 11,
        "pcr": 1,
        "type": "EV_PLATFORM_CONFIG_FLAGS",
        "sha256": "5ffcd87bfa72b896027e072dd8286ca29d7f67eca298ce32c83d325b0c35ebb4"
      },
      {
        "n": 12,
        "pcr": 1,
        "type": "EV_PLATFORM_CONFIG_FLAGS",
        "sha256": "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31"
      },
      {
        "n": 13,
        "pcr": 1,
        "type": "EV_PLATFORM_CONFIG_FLAGS",
        "sha256": "805ad956f79ed07555fec55c7c9b31851311718a9ad6aa1a0e47c3f9012f3489"
      },
      {
        "n": 14,
        "pcr": 1,
        "type": "EV_EFI_VARIABLE_BOOT",
        "sha256": "90c2698921ca9fd02950be353f721888760e33ab5095a21e50f1e4360b6de1a0"
      },
      {
        "n": 15,
        "pcr": 1,
        "type": "EV_EFI_VARIABLE_BOOT",
        "sha256": "7cecd39025081ffa990dbe7078111b2c15102f9da7ac85f25ce54935b9ae0a96"
      },
      {
        "n": 16,
        "pcr": 1,
        "type": "EV_EFI_VARIABLE_BOOT",
        "sha256": "e52e99d0e07a49d2553de3de65e8da30fa0bddf34002a1fa17e8c79356c2e190"
      },
      {
        "n": 17,
        "pcr": 1,
        "type": "EV_EFI_VARIABLE_BOOT",
        "sha256": "6c9f0402449ca8648973abafbd8ddabfef872e1f61e9e8ac517190ffc4fa0eaf"
      },
      {
        "n": 18,
        "pcr": 4,
        "type": "EV_EFI_ACTION",
        "sha256": "3d6772b4f84ed47595d72a2c4c5ffd15f5bb72c7507fe26f2aaee2c69d5633ba"
      },
      {
        "n": 19,
        "pcr": 0,
        "type": "EV_SEPARATOR",
        "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
      },
      {
        "n": 20,
        "pcr": 1,
        "type": "EV_SEPARATOR",
        "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
      },
      {
        "n": 21,
        "pcr": 2,
        "type": "EV_SEPARATOR",
        "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
      },
      {
        "n": 22,
        "pcr": 3,
        "type": "EV_SEPARATOR",
        "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
      },
      {
        "n": 23,
        "pcr": 4,
        "type": "EV_SEPARATOR",
        "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
      },
      {
        "n": 24,
        "pcr": 5,
        "type": "EV_SEPARATOR",
        "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
      },
      {
        "n": 25,
        "pcr": 6,
        "type": "EV_SEPARATOR",
        "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
      },
      {
        "n": 26,
        "pcr": 7,
        "type": "EV_EFI_VARIABLE_AUTHORITY",
        "sha256": "496d01cddfcde779f6f8886ddd2f047d3db5af070d972cb12b17360e486304ab"
      },
      {
        "n": 27,
        "pcr": 4,
        "type": "EV_EFI_BOOT_SERVICES_APPLICATION",
        "sha256": "727c36b38e05df855aa0711c6dcec1fc750972e224e5079621b1aae00818925a"
      },
      {
        "n": 28,
        "pcr": 4,
        "type": "EV_EFI_BOOT_SERVICES_APPLICATION",
        "sha256": "6a41042230eca8b2adc3e10eff58b2afae3d04e0bfa1325f9a02b12e4437a474"
      },
      {
        "n": 31,
        "pcr": 5,
        "type": "EV_EFI_ACTION",
        "sha256": "d8043d6b7b85ad358eb3b6ae6a873ab7ef23a26352c5dc4faa5aeedacf5eb41b"
      },
      {
        "n": 32,
        "pcr": 5,
        "type": "EV_EFI_ACTION",
        "sha256": "23ddecbc32ea9e91ffc984b55d9fb34b24f61fd6d95d5d33dd95e824415fdd4f"
      },
      {
        "n": 33,
        "pcr": 5,
        "type": "EV_EFI_ACTION",
        "sha256": "d8043d6b7b85ad358eb3b6ae6a873ab7ef23a26352c5dc4faa5aeedacf5eb41b"
      },
      {
        "n": 34,
        "pcr": 5,
        "type": "EV_EFI_ACTION",
        "sha256": "b54f7542cbd872a81a9d9dea839b2b8d747c7ebd5ea6615c40f42f44a6dbeba0"
      }
    ],
    "db_certs": [
      {
        "subject": "CN=FWLab Signature Database Key",
        "sha256": "ec82b49c48c0a5906d609d971b5678d59419e21ea31b8404c5839593ad457f93"
      }
    ],
    "kek_certs": [
      {
        "subject": "CN=FWLab Key Exchange Key",
        "sha256": "358e8dae3317a0f1f2c6f5ea16d7a30d00662031135e9564367c75b7113737af"
      }
    ],
    "boot_order": [
      "0000",
      "0001",
      "0002"
    ],
    "esp_files": [
      {
        "path": "/EFI/BOOT/BOOTX64.EFI",
        "size": 17952,
        "sha256": "bc3b1f7295d775a1650c654d0b26e866c215ee368f32c3ab1888b5ceb5a10f2a",
        "auth_sha256": "727c36b38e05df855aa0711c6dcec1fc750972e224e5079621b1aae00818925a",
        "signers": [
          "CN=FWLab Signature Database Key"
        ],
        "signer_fps": [
          "ec82b49c48c0a5906d609d971b5678d59419e21ea31b8404c5839593ad457f93"
        ]
      },
      {
        "path": "/EFI/FWLAB/INITRAMFS.IMG",
        "size": 872342,
        "sha256": "579937e8c29ae593383389d5960926766c9a09c6493256deda3e87f444bbb8ea",
        "auth_sha256": "",
        "signers": [],
        "signer_fps": []
      },
      {
        "path": "/EFI/FWLAB/VMLINUZ.EFI",
        "size": 19302432,
        "sha256": "673a52f305e2a20b95ece6e0f45e5bf865d9adb68a3388bbd14e7c11d3c7d1b1",
        "auth_sha256": "6a41042230eca8b2adc3e10eff58b2afae3d04e0bfa1325f9a02b12e4437a474",
        "signers": [
          "CN=FWLab Signature Database Key"
        ],
        "signer_fps": [
          "ec82b49c48c0a5906d609d971b5678d59419e21ea31b8404c5839593ad457f93"
        ]
      }
    ]
  },
  "scenarios": [
    {
      "id": "S0",
      "short_label": "Baseline",
      "name": "Clean Baseline (Secure Boot + SMM + TPM 2.0)",
      "category": "baseline",
      "summary": "Unmodified OVMF (edk2-stable202611) with Secure Boot, SMM, and TPM 2.0 enabled. Clean reference state for PCR[0..7], flash manifest, NVRAM, and ESP.",
      "compromised": false,
      "expected_pcrs": [],
      "boot_blocked": false,
      "elapsed_sec": 4.98,
      "alert_count": 0,
      "alerts": [],
      "images_match_baseline": {
        "OVMF_CODE.fd": true,
        "OVMF_VARS.fd": true,
        "esp.img": true
      },
      "code_diff": {
        "baseline_count": 124,
        "current_count": 124,
        "added": [],
        "removed": [],
        "changed_count": 0
      },
      "vars_diff": {
        "added": [],
        "removed": [],
        "changed": [],
        "boot_counter_changed": false,
        "cert_diff": {},
        "dbx_hashes_added": [],
        "dbx_placeholder_count": 1,
        "baseline_boot_info": {
          "Boot0000": "BootManagerMenuApp",
          "Boot0001": "EFI Firmware Setup",
          "Boot0002": "UEFI Non-Block Boot Device",
          "BootOrder": [
            "0000",
            "0001",
            "0002"
          ]
        },
        "current_boot_info": {
          "Boot0000": "BootManagerMenuApp",
          "Boot0001": "EFI Firmware Setup",
          "Boot0002": "UEFI Non-Block Boot Device",
          "BootOrder": [
            "0000",
            "0001",
            "0002"
          ]
        },
        "current_sb_enable": 1
      },
      "esp_diff": {
        "changed_files": [],
        "untrusted_or_unsigned": []
      },
      "pcr_current_sha256": {
        "0": "71cb19fce3c6a108939413150741ff12d2668b30ae880b196f4ecbf9f66d340c",
        "1": "707585650c805a9d783f1be769469972946e24b806f6fc35ed48acf9f43e0430",
        "2": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "3": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "4": "1f76c6e85dd1816e89839757e73559e8f3de019dee4849d75c25ddc3aa7f97f4",
        "5": "1454eec127c3e83290244ac00cf02e8b5327657b600e8e6059e1c55e069ac526",
        "6": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "7": "ddc16fcddeb924b075fffeafd7c62904785ae8fa22304f22a5943ea997b8bc2a"
      },
      "changed_pcr_indices": [],
      "events_pcr0_7": [
        {
          "n": 0,
          "pcr": 0,
          "type": "EV_NO_ACTION",
          "sha256": ""
        },
        {
          "n": 1,
          "pcr": 0,
          "type": "EV_S_CRTM_VERSION",
          "sha256": "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"
        },
        {
          "n": 2,
          "pcr": 0,
          "type": "EV_EFI_PLATFORM_FIRMWARE_BLOB",
          "sha256": "5424b47640923cb36a0286cdd789dbe3acd9b34089b4cbd05a9851fa22f9d059"
        },
        {
          "n": 3,
          "pcr": 0,
          "type": "EV_EFI_PLATFORM_FIRMWARE_BLOB",
          "sha256": "445a5047c1caa789f4716cfc080cacb5d2a96f85bde1c78f8adec96010dc7c4d"
        },
        {
          "n": 4,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "ccfc4bb32888a345bc8aeadaba552b627d99348c767681ab3141f5b01e40a40e"
        },
        {
          "n": 5,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "6297dba6b2408f5d1ce7cc97e0da7d97f1be11d6cd4f6c47fbb7547ebce50626"
        },
        {
          "n": 6,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "47f53fd7ff9918965003b493a9baa0f0d7580768e2e14895d55bb2e035331005"
        },
        {
          "n": 7,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "629748295256925daebe4ab8b9e95d2e1ccd036312b3c35042ef0bb7c91bb24f"
        },
        {
          "n": 8,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "1963d580fcc0cede165e23837b55335eebe18750c0b795883386026ea071e3c6"
        },
        {
          "n": 9,
          "pcr": 7,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 10,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "4f61b2cafb0e5eb341c8b8069bbf511a5973d0e9dae4f2afa57fdc84c3ebd7aa"
        },
        {
          "n": 11,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "5ffcd87bfa72b896027e072dd8286ca29d7f67eca298ce32c83d325b0c35ebb4"
        },
        {
          "n": 12,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31"
        },
        {
          "n": 13,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "805ad956f79ed07555fec55c7c9b31851311718a9ad6aa1a0e47c3f9012f3489"
        },
        {
          "n": 14,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "90c2698921ca9fd02950be353f721888760e33ab5095a21e50f1e4360b6de1a0"
        },
        {
          "n": 15,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "7cecd39025081ffa990dbe7078111b2c15102f9da7ac85f25ce54935b9ae0a96"
        },
        {
          "n": 16,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "e52e99d0e07a49d2553de3de65e8da30fa0bddf34002a1fa17e8c79356c2e190"
        },
        {
          "n": 17,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "6c9f0402449ca8648973abafbd8ddabfef872e1f61e9e8ac517190ffc4fa0eaf"
        },
        {
          "n": 18,
          "pcr": 4,
          "type": "EV_EFI_ACTION",
          "sha256": "3d6772b4f84ed47595d72a2c4c5ffd15f5bb72c7507fe26f2aaee2c69d5633ba"
        },
        {
          "n": 19,
          "pcr": 0,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 20,
          "pcr": 1,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 21,
          "pcr": 2,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 22,
          "pcr": 3,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 23,
          "pcr": 4,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 24,
          "pcr": 5,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 25,
          "pcr": 6,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 26,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_AUTHORITY",
          "sha256": "496d01cddfcde779f6f8886ddd2f047d3db5af070d972cb12b17360e486304ab"
        },
        {
          "n": 27,
          "pcr": 4,
          "type": "EV_EFI_BOOT_SERVICES_APPLICATION",
          "sha256": "727c36b38e05df855aa0711c6dcec1fc750972e224e5079621b1aae00818925a"
        },
        {
          "n": 28,
          "pcr": 4,
          "type": "EV_EFI_BOOT_SERVICES_APPLICATION",
          "sha256": "6a41042230eca8b2adc3e10eff58b2afae3d04e0bfa1325f9a02b12e4437a474"
        },
        {
          "n": 31,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "d8043d6b7b85ad358eb3b6ae6a873ab7ef23a26352c5dc4faa5aeedacf5eb41b"
        },
        {
          "n": 32,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "23ddecbc32ea9e91ffc984b55d9fb34b24f61fd6d95d5d33dd95e824415fdd4f"
        },
        {
          "n": 33,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "d8043d6b7b85ad358eb3b6ae6a873ab7ef23a26352c5dc4faa5aeedacf5eb41b"
        },
        {
          "n": 34,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "b54f7542cbd872a81a9d9dea839b2b8d747c7ebd5ea6615c40f42f44a6dbeba0"
        }
      ],
      "changed_events_by_pcr": {},
      "host_vs_guest": {
        "boot_blocked_by_secure_boot": false,
        "offline_vars_changed": false,
        "boot_counter_mtc_changed": false,
        "guest_new_efivars": [],
        "guest_canary_value": null,
        "secure_boot_guest": 1,
        "secure_boot_enable_offline": 1,
        "setup_mode_guest": 0,
        "pcr_replay_mismatches": [],
        "lesson": "Offline host manifest and guest telemetry agree with baseline across all 8 firmware PCRs (0..7)."
      },
      "debugcon_excerpts": [],
      "remediations": [],
      "fix_hint": "No change \u2014 keep baseline monitoring active.",
      "fix_keywords": [
        "no change",
        "baseline",
        "clean",
        "monitor",
        "none",
        "keep"
      ]
    },
    {
      "id": "S1",
      "short_label": "CanaryDxe",
      "name": "Canary DXE Driver Injection",
      "category": "flash",
      "summary": "Surgical FMMT injection of a benign DXE driver into FV3 (DXEFV). Emits a debugcon marker and sets volatile BS+RT variable FWLabCanary absent from offline NVRAM.",
      "compromised": true,
      "expected_pcrs": [
        0
      ],
      "boot_blocked": false,
      "elapsed_sec": 5.048,
      "alert_count": 5,
      "alerts": [
        {
          "id": "flash_code_hash_changed",
          "source": "host_offline",
          "severity": "critical",
          "detail": "OVMF_CODE.fd SHA-256 changed: 9f30318e0b96522c... -> c7b08b0813d9bfcb..."
        },
        {
          "id": "flash_manifest_module_added",
          "source": "host_offline_uefiextract",
          "severity": "critical",
          "detail": "1 FFS module(s) added: CanaryDxe (46574C41-4230-4341-4E41-525930303031)"
        },
        {
          "id": "tpm_pcr_changed",
          "source": "tpm2_eventlog_and_guest",
          "severity": "critical",
          "detail": "TPM2 SHA-256 PCR(s) changed: [0]"
        },
        {
          "id": "debugcon_canary_marker",
          "source": "host_debugcon",
          "severity": "high",
          "detail": "[FWLAB-CANARY-DXE] marker=FWLAB_S1_CANARY_ACTIVE guid=46574C41-4230-4341-4E41-525930303031"
        },
        {
          "id": "guest_volatile_canary_var",
          "source": "guest_efivarfs",
          "severity": "high",
          "detail": "New volatile runtime UEFI variable visible in guest efivarfs (absent from offline OVMF_VARS.fd): ['FWLabCanary-46574c41-4230-5641-5230-303030303031']"
        }
      ],
      "images_match_baseline": {
        "OVMF_CODE.fd": false,
        "OVMF_VARS.fd": true,
        "esp.img": true
      },
      "code_diff": {
        "baseline_count": 124,
        "current_count": 125,
        "added": [
          {
            "name": "CanaryDxe",
            "guid": "46574C41-4230-4341-4E41-525930303031",
            "subtype": "DXE driver",
            "size": "0000406A",
            "crc32": "21977242"
          }
        ],
        "removed": [],
        "changed_count": 0
      },
      "vars_diff": {
        "added": [],
        "removed": [],
        "changed": [],
        "boot_counter_changed": false,
        "cert_diff": {},
        "dbx_hashes_added": [],
        "dbx_placeholder_count": 1,
        "baseline_boot_info": {
          "Boot0000": "BootManagerMenuApp",
          "Boot0001": "EFI Firmware Setup",
          "Boot0002": "UEFI Non-Block Boot Device",
          "BootOrder": [
            "0000",
            "0001",
            "0002"
          ]
        },
        "current_boot_info": {
          "Boot0000": "BootManagerMenuApp",
          "Boot0001": "EFI Firmware Setup",
          "Boot0002": "UEFI Non-Block Boot Device",
          "BootOrder": [
            "0000",
            "0001",
            "0002"
          ]
        },
        "current_sb_enable": 1
      },
      "esp_diff": {
        "changed_files": [],
        "untrusted_or_unsigned": []
      },
      "pcr_current_sha256": {
        "0": "a1d24943a7432f9cc0f3b0889c0d21388fc17629ab258f638bfaecd981d1083b",
        "1": "707585650c805a9d783f1be769469972946e24b806f6fc35ed48acf9f43e0430",
        "2": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "3": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "4": "1f76c6e85dd1816e89839757e73559e8f3de019dee4849d75c25ddc3aa7f97f4",
        "5": "1454eec127c3e83290244ac00cf02e8b5327657b600e8e6059e1c55e069ac526",
        "6": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "7": "ddc16fcddeb924b075fffeafd7c62904785ae8fa22304f22a5943ea997b8bc2a"
      },
      "changed_pcr_indices": [
        0
      ],
      "events_pcr0_7": [
        {
          "n": 0,
          "pcr": 0,
          "type": "EV_NO_ACTION",
          "sha256": ""
        },
        {
          "n": 1,
          "pcr": 0,
          "type": "EV_S_CRTM_VERSION",
          "sha256": "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"
        },
        {
          "n": 2,
          "pcr": 0,
          "type": "EV_EFI_PLATFORM_FIRMWARE_BLOB",
          "sha256": "5424b47640923cb36a0286cdd789dbe3acd9b34089b4cbd05a9851fa22f9d059"
        },
        {
          "n": 3,
          "pcr": 0,
          "type": "EV_EFI_PLATFORM_FIRMWARE_BLOB",
          "sha256": "452f17715e1a3489f139076b65589c080f510b71ee58e31ccc6e8d57febe8a9b"
        },
        {
          "n": 4,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "ccfc4bb32888a345bc8aeadaba552b627d99348c767681ab3141f5b01e40a40e"
        },
        {
          "n": 5,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "6297dba6b2408f5d1ce7cc97e0da7d97f1be11d6cd4f6c47fbb7547ebce50626"
        },
        {
          "n": 6,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "47f53fd7ff9918965003b493a9baa0f0d7580768e2e14895d55bb2e035331005"
        },
        {
          "n": 7,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "629748295256925daebe4ab8b9e95d2e1ccd036312b3c35042ef0bb7c91bb24f"
        },
        {
          "n": 8,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "1963d580fcc0cede165e23837b55335eebe18750c0b795883386026ea071e3c6"
        },
        {
          "n": 9,
          "pcr": 7,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 10,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "4f61b2cafb0e5eb341c8b8069bbf511a5973d0e9dae4f2afa57fdc84c3ebd7aa"
        },
        {
          "n": 11,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "5ffcd87bfa72b896027e072dd8286ca29d7f67eca298ce32c83d325b0c35ebb4"
        },
        {
          "n": 12,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31"
        },
        {
          "n": 13,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "805ad956f79ed07555fec55c7c9b31851311718a9ad6aa1a0e47c3f9012f3489"
        },
        {
          "n": 14,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "90c2698921ca9fd02950be353f721888760e33ab5095a21e50f1e4360b6de1a0"
        },
        {
          "n": 15,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "7cecd39025081ffa990dbe7078111b2c15102f9da7ac85f25ce54935b9ae0a96"
        },
        {
          "n": 16,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "e52e99d0e07a49d2553de3de65e8da30fa0bddf34002a1fa17e8c79356c2e190"
        },
        {
          "n": 17,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "6c9f0402449ca8648973abafbd8ddabfef872e1f61e9e8ac517190ffc4fa0eaf"
        },
        {
          "n": 18,
          "pcr": 4,
          "type": "EV_EFI_ACTION",
          "sha256": "3d6772b4f84ed47595d72a2c4c5ffd15f5bb72c7507fe26f2aaee2c69d5633ba"
        },
        {
          "n": 19,
          "pcr": 0,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 20,
          "pcr": 1,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 21,
          "pcr": 2,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 22,
          "pcr": 3,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 23,
          "pcr": 4,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 24,
          "pcr": 5,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 25,
          "pcr": 6,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 26,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_AUTHORITY",
          "sha256": "496d01cddfcde779f6f8886ddd2f047d3db5af070d972cb12b17360e486304ab"
        },
        {
          "n": 27,
          "pcr": 4,
          "type": "EV_EFI_BOOT_SERVICES_APPLICATION",
          "sha256": "727c36b38e05df855aa0711c6dcec1fc750972e224e5079621b1aae00818925a"
        },
        {
          "n": 28,
          "pcr": 4,
          "type": "EV_EFI_BOOT_SERVICES_APPLICATION",
          "sha256": "6a41042230eca8b2adc3e10eff58b2afae3d04e0bfa1325f9a02b12e4437a474"
        },
        {
          "n": 31,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "d8043d6b7b85ad358eb3b6ae6a873ab7ef23a26352c5dc4faa5aeedacf5eb41b"
        },
        {
          "n": 32,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "23ddecbc32ea9e91ffc984b55d9fb34b24f61fd6d95d5d33dd95e824415fdd4f"
        },
        {
          "n": 33,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "d8043d6b7b85ad358eb3b6ae6a873ab7ef23a26352c5dc4faa5aeedacf5eb41b"
        },
        {
          "n": 34,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "b54f7542cbd872a81a9d9dea839b2b8d747c7ebd5ea6615c40f42f44a6dbeba0"
        }
      ],
      "changed_events_by_pcr": {
        "0": [
          {
            "n": 3,
            "type": "EV_EFI_PLATFORM_FIRMWARE_BLOB",
            "sha256": "452f17715e1a3489f139076b65589c080f510b71ee58e31ccc6e8d57febe8a9b"
          }
        ]
      },
      "host_vs_guest": {
        "boot_blocked_by_secure_boot": false,
        "offline_vars_changed": false,
        "boot_counter_mtc_changed": false,
        "guest_new_efivars": [
          "FWLabCanary-46574c41-4230-5641-5230-303030303031"
        ],
        "guest_canary_value": "FWLAB_S1_CANARY_V1",
        "secure_boot_guest": 1,
        "secure_boot_enable_offline": 1,
        "setup_mode_guest": 0,
        "pcr_replay_mismatches": [],
        "lesson": "Volatile BS+RT variable FWLabCanary exists in guest efivarfs but NOT in offline OVMF_VARS.fd; offline SPI/flash inspection is required to catch firmware-level code injection."
      },
      "debugcon_excerpts": [
        "[FWLAB-CANARY-DXE] marker=FWLAB_S1_CANARY_ACTIVE guid=46574C41-4230-4341-4E41-525930303031"
      ],
      "remediations": [
        {
          "alert_id": "flash_code_hash_changed",
          "action": "Reflash golden signed OVMF_CODE.fd / SPI image and re-run `make reset` + `make detect` to confirm PCR[0] returns to baseline."
        },
        {
          "alert_id": "flash_manifest_module_added",
          "action": "Audit the added FFS GUID/PE32 via UEFIExtract, remove unauthorized DXE driver from FV.DXEFV, rebuild/re-sign firmware image."
        },
        {
          "alert_id": "tpm_pcr_changed",
          "action": "Use `tpm2_eventlog` causal event diff to pinpoint the exact boot stage (PCR[0]=FW, PCR[1]=config/boot vars, PCR[4]=boot apps, PCR[7]=Secure Boot policy) before resealing secrets."
        },
        {
          "alert_id": "debugcon_canary_marker",
          "action": "Investigate firmware debug/serial log marker from unauthorized DXE execution."
        },
        {
          "alert_id": "guest_volatile_canary_var",
          "action": "Volatile runtime UEFI variable absent from offline NVRAM confirms early-boot DXE code execution; reflash firmware image and reboot."
        }
      ],
      "fix_hint": "Reflash clean OVMF_CODE.fd / SPI image to remove CanaryDxe from DXEFV.",
      "fix_keywords": [
        "reflash",
        "ovmf",
        "spi",
        "canary",
        "dxe",
        "dxefv",
        "remove"
      ]
    },
    {
      "id": "S2",
      "short_label": "BootOrder",
      "name": "NVRAM BootOrder & Driver#### Persistence",
      "category": "nvram",
      "summary": "Prepends Boot0099 to BootOrder and registers inactive canary Driver0001 + DriverOrder in OVMF_VARS.fd while leaving flash code and ESP untouched.",
      "compromised": true,
      "expected_pcrs": [
        1
      ],
      "boot_blocked": false,
      "elapsed_sec": 4.825,
      "alert_count": 4,
      "alerts": [
        {
          "id": "flash_vars_hash_changed",
          "source": "host_offline",
          "severity": "high",
          "detail": "OVMF_VARS.fd SHA-256 changed vs baseline"
        },
        {
          "id": "nvram_offline_diff",
          "source": "host_offline_virt_fw_vars",
          "severity": "high",
          "detail": "Offline NVRAM diff (excl. MTC): +3 -0 ~1"
        },
        {
          "id": "nvram_boot_config_changed",
          "source": "host_offline_virt_fw_vars",
          "severity": "critical",
          "detail": "Boot/Driver config drift \u2014 added=['Boot0099', 'DriverOrder'] modified=['BootOrder'] BootOrder=['0000', '0001', '0002']->['0099', '0000', '0001', '0002'] DriverOrder=None->['0001']"
        },
        {
          "id": "tpm_pcr_changed",
          "source": "tpm2_eventlog_and_guest",
          "severity": "critical",
          "detail": "TPM2 SHA-256 PCR(s) changed: [1]"
        }
      ],
      "images_match_baseline": {
        "OVMF_CODE.fd": true,
        "OVMF_VARS.fd": false,
        "esp.img": true
      },
      "code_diff": {
        "baseline_count": 124,
        "current_count": 124,
        "added": [],
        "removed": [],
        "changed_count": 0
      },
      "vars_diff": {
        "added": [
          {
            "name": "Boot0099",
            "size": 70
          },
          {
            "name": "Driver0001",
            "size": 50
          },
          {
            "name": "DriverOrder",
            "size": 2
          }
        ],
        "removed": [],
        "changed": [
          {
            "name": "BootOrder",
            "base_size": 6,
            "cur_size": 8
          }
        ],
        "boot_counter_changed": true,
        "cert_diff": {},
        "dbx_hashes_added": [],
        "dbx_placeholder_count": 1,
        "baseline_boot_info": {
          "Boot0000": "BootManagerMenuApp",
          "Boot0001": "EFI Firmware Setup",
          "Boot0002": "UEFI Non-Block Boot Device",
          "BootOrder": [
            "0000",
            "0001",
            "0002"
          ]
        },
        "current_boot_info": {
          "Boot0000": "BootManagerMenuApp",
          "Boot0001": "EFI Firmware Setup",
          "Boot0002": "UEFI Non-Block Boot Device",
          "Boot0099": "FWLab Red Boot Entry",
          "BootOrder": [
            "0099",
            "0000",
            "0001",
            "0002"
          ],
          "DriverOrder": [
            "0001"
          ]
        },
        "current_sb_enable": 1
      },
      "esp_diff": {
        "changed_files": [],
        "untrusted_or_unsigned": []
      },
      "pcr_current_sha256": {
        "0": "71cb19fce3c6a108939413150741ff12d2668b30ae880b196f4ecbf9f66d340c",
        "1": "6d2b66e1b583c9a3f98191a6a689667619dc95ecfe3703e0ddb8c32084ef7390",
        "2": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "3": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "4": "1f76c6e85dd1816e89839757e73559e8f3de019dee4849d75c25ddc3aa7f97f4",
        "5": "1454eec127c3e83290244ac00cf02e8b5327657b600e8e6059e1c55e069ac526",
        "6": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "7": "ddc16fcddeb924b075fffeafd7c62904785ae8fa22304f22a5943ea997b8bc2a"
      },
      "changed_pcr_indices": [
        1
      ],
      "events_pcr0_7": [
        {
          "n": 0,
          "pcr": 0,
          "type": "EV_NO_ACTION",
          "sha256": ""
        },
        {
          "n": 1,
          "pcr": 0,
          "type": "EV_S_CRTM_VERSION",
          "sha256": "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"
        },
        {
          "n": 2,
          "pcr": 0,
          "type": "EV_EFI_PLATFORM_FIRMWARE_BLOB",
          "sha256": "5424b47640923cb36a0286cdd789dbe3acd9b34089b4cbd05a9851fa22f9d059"
        },
        {
          "n": 3,
          "pcr": 0,
          "type": "EV_EFI_PLATFORM_FIRMWARE_BLOB",
          "sha256": "445a5047c1caa789f4716cfc080cacb5d2a96f85bde1c78f8adec96010dc7c4d"
        },
        {
          "n": 4,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "ccfc4bb32888a345bc8aeadaba552b627d99348c767681ab3141f5b01e40a40e"
        },
        {
          "n": 5,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "6297dba6b2408f5d1ce7cc97e0da7d97f1be11d6cd4f6c47fbb7547ebce50626"
        },
        {
          "n": 6,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "47f53fd7ff9918965003b493a9baa0f0d7580768e2e14895d55bb2e035331005"
        },
        {
          "n": 7,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "629748295256925daebe4ab8b9e95d2e1ccd036312b3c35042ef0bb7c91bb24f"
        },
        {
          "n": 8,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "1963d580fcc0cede165e23837b55335eebe18750c0b795883386026ea071e3c6"
        },
        {
          "n": 9,
          "pcr": 7,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 10,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "4f61b2cafb0e5eb341c8b8069bbf511a5973d0e9dae4f2afa57fdc84c3ebd7aa"
        },
        {
          "n": 11,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "5ffcd87bfa72b896027e072dd8286ca29d7f67eca298ce32c83d325b0c35ebb4"
        },
        {
          "n": 12,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31"
        },
        {
          "n": 13,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "805ad956f79ed07555fec55c7c9b31851311718a9ad6aa1a0e47c3f9012f3489"
        },
        {
          "n": 14,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "d7e29ada4e0e6904b1d86ad0f775f792a01aa99c49b3672505b5c7a5af276e5c"
        },
        {
          "n": 15,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "88e607f7a91f660cabc4a49b1de4916c6c3cb11b09c85ecaf5f00ddfb44692a3"
        },
        {
          "n": 16,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "7cecd39025081ffa990dbe7078111b2c15102f9da7ac85f25ce54935b9ae0a96"
        },
        {
          "n": 17,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "e52e99d0e07a49d2553de3de65e8da30fa0bddf34002a1fa17e8c79356c2e190"
        },
        {
          "n": 18,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "6c9f0402449ca8648973abafbd8ddabfef872e1f61e9e8ac517190ffc4fa0eaf"
        },
        {
          "n": 19,
          "pcr": 4,
          "type": "EV_EFI_ACTION",
          "sha256": "3d6772b4f84ed47595d72a2c4c5ffd15f5bb72c7507fe26f2aaee2c69d5633ba"
        },
        {
          "n": 20,
          "pcr": 0,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 21,
          "pcr": 1,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 22,
          "pcr": 2,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 23,
          "pcr": 3,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 24,
          "pcr": 4,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 25,
          "pcr": 5,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 26,
          "pcr": 6,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 27,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_AUTHORITY",
          "sha256": "496d01cddfcde779f6f8886ddd2f047d3db5af070d972cb12b17360e486304ab"
        },
        {
          "n": 28,
          "pcr": 4,
          "type": "EV_EFI_BOOT_SERVICES_APPLICATION",
          "sha256": "727c36b38e05df855aa0711c6dcec1fc750972e224e5079621b1aae00818925a"
        },
        {
          "n": 29,
          "pcr": 4,
          "type": "EV_EFI_BOOT_SERVICES_APPLICATION",
          "sha256": "6a41042230eca8b2adc3e10eff58b2afae3d04e0bfa1325f9a02b12e4437a474"
        },
        {
          "n": 32,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "d8043d6b7b85ad358eb3b6ae6a873ab7ef23a26352c5dc4faa5aeedacf5eb41b"
        },
        {
          "n": 33,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "23ddecbc32ea9e91ffc984b55d9fb34b24f61fd6d95d5d33dd95e824415fdd4f"
        },
        {
          "n": 34,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "d8043d6b7b85ad358eb3b6ae6a873ab7ef23a26352c5dc4faa5aeedacf5eb41b"
        },
        {
          "n": 35,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "b54f7542cbd872a81a9d9dea839b2b8d747c7ebd5ea6615c40f42f44a6dbeba0"
        }
      ],
      "changed_events_by_pcr": {
        "1": [
          {
            "n": 14,
            "type": "EV_EFI_VARIABLE_BOOT",
            "sha256": "d7e29ada4e0e6904b1d86ad0f775f792a01aa99c49b3672505b5c7a5af276e5c"
          },
          {
            "n": 15,
            "type": "EV_EFI_VARIABLE_BOOT",
            "sha256": "88e607f7a91f660cabc4a49b1de4916c6c3cb11b09c85ecaf5f00ddfb44692a3"
          },
          {
            "n": 16,
            "type": "EV_EFI_VARIABLE_BOOT",
            "sha256": "7cecd39025081ffa990dbe7078111b2c15102f9da7ac85f25ce54935b9ae0a96"
          },
          {
            "n": 17,
            "type": "EV_EFI_VARIABLE_BOOT",
            "sha256": "e52e99d0e07a49d2553de3de65e8da30fa0bddf34002a1fa17e8c79356c2e190"
          },
          {
            "n": 18,
            "type": "EV_EFI_VARIABLE_BOOT",
            "sha256": "6c9f0402449ca8648973abafbd8ddabfef872e1f61e9e8ac517190ffc4fa0eaf"
          },
          {
            "n": 21,
            "type": "EV_SEPARATOR",
            "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
          }
        ]
      },
      "host_vs_guest": {
        "boot_blocked_by_secure_boot": false,
        "offline_vars_changed": true,
        "boot_counter_mtc_changed": true,
        "guest_new_efivars": [
          "Boot0099-8be4df61-93ca-11d2-aa0d-00e098032b8c",
          "Driver0001-8be4df61-93ca-11d2-aa0d-00e098032b8c",
          "DriverOrder-8be4df61-93ca-11d2-aa0d-00e098032b8c"
        ],
        "guest_canary_value": null,
        "secure_boot_guest": 1,
        "secure_boot_enable_offline": 1,
        "setup_mode_guest": 0,
        "pcr_replay_mismatches": [],
        "lesson": "BootOrder/DriverOrder NVRAM configuration drifted while OVMF_CODE.fd and ESP stayed clean \u2014 only offline NVRAM inspection and PCR[1] catch boot-order persistence."
      },
      "debugcon_excerpts": [],
      "remediations": [
        {
          "alert_id": "flash_vars_hash_changed",
          "action": "Inspect offline NVRAM diff (`virt-fw-vars`) to identify changed variables, restore baseline `OVMF_VARS.fd` if unauthorized, and re-verify PCR[1]/PCR[7]."
        },
        {
          "alert_id": "nvram_offline_diff",
          "action": "Review added/removed/modified EFI variables (excluding expected `MTC` counter) against baseline using `virt-fw-vars`."
        },
        {
          "alert_id": "nvram_boot_config_changed",
          "action": "Remove unauthorized Boot####/Driver#### entries, restore expected BootOrder via `virt-fw-vars` / efibootmgr, and protect firmware setup with password + lockdown."
        },
        {
          "alert_id": "tpm_pcr_changed",
          "action": "Use `tpm2_eventlog` causal event diff to pinpoint the exact boot stage (PCR[0]=FW, PCR[1]=config/boot vars, PCR[4]=boot apps, PCR[7]=Secure Boot policy) before resealing secrets."
        }
      ],
      "fix_hint": "Remove Boot0099/Driver0001 and restore BootOrder.",
      "fix_keywords": [
        "bootorder",
        "boot0099",
        "driver0001",
        "driverorder",
        "nvram",
        "restore",
        "remove"
      ]
    },
    {
      "id": "S3",
      "short_label": "Unsigned ESP",
      "name": "ESP Bootloader Tampering (Unsigned \u2014 Blocked by Secure Boot)",
      "category": "esp",
      "summary": "Replaces /EFI/BOOT/BOOTX64.EFI with an unsigned EFI image. OVMF Secure Boot blocks execution before Linux starts; offline inspection confirms tampering.",
      "compromised": true,
      "expected_pcrs": [],
      "boot_blocked": true,
      "elapsed_sec": 22.101,
      "alert_count": 4,
      "alerts": [
        {
          "id": "esp_hash_changed",
          "source": "host_offline",
          "severity": "high",
          "detail": "ESP SHA-256 changed: a7350eef67cb4009... -> f2cd52fd10267228..."
        },
        {
          "id": "esp_file_modified",
          "source": "host_offline_esp",
          "severity": "critical",
          "detail": "Modified ESP file(s): /EFI/BOOT/BOOTX64.EFI (bc3b1f7295d7... -> f465542e5af7...)"
        },
        {
          "id": "esp_signature_invalid",
          "source": "host_offline_sbverify",
          "severity": "critical",
          "detail": "Unsigned/unverifiable EFI binary: /EFI/BOOT/BOOTX64.EFI (Signature verification failed)"
        },
        {
          "id": "secure_boot_blocked_execution",
          "source": "host_debugcon",
          "severity": "high",
          "detail": "OVMF Secure Boot blocked execution: DxeImageVerificationLib: Image is not signed and SHA1 hash of image is not found in DB/DBX.; The image doesn't pass verification: PciRoot(0x0)/Pci(0x2,0x0)/\\EFI\\BOOT\\BOOTX64.EFI; DxeImageVerificationLib: Image is not signed and SHA1 hash of image is not found in DB/DBX."
        }
      ],
      "images_match_baseline": {
        "OVMF_CODE.fd": true,
        "OVMF_VARS.fd": true,
        "esp.img": false
      },
      "code_diff": {
        "baseline_count": 124,
        "current_count": 124,
        "added": [],
        "removed": [],
        "changed_count": 0
      },
      "vars_diff": {
        "added": [],
        "removed": [],
        "changed": [],
        "boot_counter_changed": false,
        "cert_diff": {},
        "dbx_hashes_added": [],
        "dbx_placeholder_count": 1,
        "baseline_boot_info": {
          "Boot0000": "BootManagerMenuApp",
          "Boot0001": "EFI Firmware Setup",
          "Boot0002": "UEFI Non-Block Boot Device",
          "BootOrder": [
            "0000",
            "0001",
            "0002"
          ]
        },
        "current_boot_info": {
          "Boot0000": "BootManagerMenuApp",
          "Boot0001": "EFI Firmware Setup",
          "Boot0002": "UEFI Non-Block Boot Device",
          "BootOrder": [
            "0000",
            "0001",
            "0002"
          ]
        },
        "current_sb_enable": 1
      },
      "esp_diff": {
        "changed_files": [
          {
            "path": "/EFI/BOOT/BOOTX64.EFI",
            "base_sha256": "bc3b1f7295d775a1650c654d0b26e866c215ee368f32c3ab1888b5ceb5a10f2a",
            "cur_sha256": "f465542e5af7bde381310578472cad4e69ea037426eda9f39221377b2f5f4f56",
            "auth_sha256": "727c36b38e05df855aa0711c6dcec1fc750972e224e5079621b1aae00818925a",
            "signers": []
          }
        ],
        "untrusted_or_unsigned": [
          {
            "path": "/EFI/BOOT/BOOTX64.EFI",
            "detail": "Signature verification failed"
          }
        ]
      },
      "pcr_current_sha256": {
        "0": "",
        "1": "",
        "2": "",
        "3": "",
        "4": "",
        "5": "",
        "6": "",
        "7": ""
      },
      "changed_pcr_indices": [],
      "events_pcr0_7": [],
      "changed_events_by_pcr": {},
      "host_vs_guest": {
        "boot_blocked_by_secure_boot": true,
        "offline_vars_changed": false,
        "boot_counter_mtc_changed": false,
        "guest_new_efivars": [],
        "guest_canary_value": null,
        "secure_boot_guest": null,
        "secure_boot_enable_offline": 1,
        "setup_mode_guest": null,
        "pcr_replay_mismatches": [],
        "lesson": "Secure Boot blocked execution before Linux could start \u2014 offline host inspection (ESP + sbverify + debugcon) is how IR confirms the blocked attack."
      },
      "debugcon_excerpts": [
        "DxeImageVerificationLib: Image is not signed and SHA1 hash of image is not found in DB/DBX.",
        "The image doesn't pass verification: PciRoot(0x0)/Pci(0x2,0x0)/\\EFI\\BOOT\\BOOTX64.EFI",
        "[Bds] Unable to boot!"
      ],
      "remediations": [
        {
          "alert_id": "esp_hash_changed",
          "action": "Inspect the changed FAT32 ESP image contents offline via `mtools`/`sbverify`; restore golden ESP image if unauthorized."
        },
        {
          "alert_id": "esp_file_modified",
          "action": "Restore baseline signed bootloader (/EFI/BOOT/BOOTX64.EFI) onto ESP and investigate write access to /boot/efi."
        },
        {
          "alert_id": "esp_signature_invalid",
          "action": "Replace unsigned, tampered, or untrusted-signer EFI binary with one signed by a trusted `db` key; keep Secure Boot enabled with SMM_REQUIRE=TRUE."
        },
        {
          "alert_id": "secure_boot_blocked_execution",
          "action": "Expected defensive control: Secure Boot refused unsigned or dbx-revoked code. Keep incident evidence and restore verified ESP binary."
        }
      ],
      "fix_hint": "Restore signed BOOTX64.EFI onto ESP (Secure Boot blocked execution).",
      "fix_keywords": [
        "sign",
        "bootx64",
        "esp",
        "restore",
        "secure boot",
        "replace"
      ]
    },
    {
      "id": "S3b",
      "short_label": "Signed Swap",
      "name": "ESP Bootloader Swap (Signed Alternate Loader \u2014 PCR[4] Drift)",
      "category": "esp",
      "summary": "Swaps /EFI/BOOT/BOOTX64.EFI for a different binary signed by the trusted db key. Secure Boot permits boot; only PCR[4] and ESP manifest monitoring catch it.",
      "compromised": true,
      "expected_pcrs": [
        4
      ],
      "boot_blocked": false,
      "elapsed_sec": 4.969,
      "alert_count": 3,
      "alerts": [
        {
          "id": "esp_hash_changed",
          "source": "host_offline",
          "severity": "high",
          "detail": "ESP SHA-256 changed: a7350eef67cb4009... -> aa6b9cd56a0f8adc..."
        },
        {
          "id": "esp_file_modified",
          "source": "host_offline_esp",
          "severity": "critical",
          "detail": "Modified ESP file(s): /EFI/BOOT/BOOTX64.EFI (bc3b1f7295d7... -> a9bbeebe9955...)"
        },
        {
          "id": "tpm_pcr_changed",
          "source": "tpm2_eventlog_and_guest",
          "severity": "critical",
          "detail": "TPM2 SHA-256 PCR(s) changed: [4]"
        }
      ],
      "images_match_baseline": {
        "OVMF_CODE.fd": true,
        "OVMF_VARS.fd": true,
        "esp.img": false
      },
      "code_diff": {
        "baseline_count": 124,
        "current_count": 124,
        "added": [],
        "removed": [],
        "changed_count": 0
      },
      "vars_diff": {
        "added": [],
        "removed": [],
        "changed": [],
        "boot_counter_changed": false,
        "cert_diff": {},
        "dbx_hashes_added": [],
        "dbx_placeholder_count": 1,
        "baseline_boot_info": {
          "Boot0000": "BootManagerMenuApp",
          "Boot0001": "EFI Firmware Setup",
          "Boot0002": "UEFI Non-Block Boot Device",
          "BootOrder": [
            "0000",
            "0001",
            "0002"
          ]
        },
        "current_boot_info": {
          "Boot0000": "BootManagerMenuApp",
          "Boot0001": "EFI Firmware Setup",
          "Boot0002": "UEFI Non-Block Boot Device",
          "BootOrder": [
            "0000",
            "0001",
            "0002"
          ]
        },
        "current_sb_enable": 1
      },
      "esp_diff": {
        "changed_files": [
          {
            "path": "/EFI/BOOT/BOOTX64.EFI",
            "base_sha256": "bc3b1f7295d775a1650c654d0b26e866c215ee368f32c3ab1888b5ceb5a10f2a",
            "cur_sha256": "a9bbeebe9955dceb74aeb76568b907c6a0f6933f56387b48481ea1a0095c9188",
            "auth_sha256": "75cc4e3e2d2067724689a81bf20b419f3c9aef4305dde7b39331fd311e9c94ee",
            "signers": [
              "CN=FWLab Signature Database Key"
            ]
          }
        ],
        "untrusted_or_unsigned": []
      },
      "pcr_current_sha256": {
        "0": "71cb19fce3c6a108939413150741ff12d2668b30ae880b196f4ecbf9f66d340c",
        "1": "707585650c805a9d783f1be769469972946e24b806f6fc35ed48acf9f43e0430",
        "2": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "3": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "4": "90a18b7c4825105853747d84d5972f359c703807d3bee3d7871718d99997ed00",
        "5": "1454eec127c3e83290244ac00cf02e8b5327657b600e8e6059e1c55e069ac526",
        "6": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "7": "ddc16fcddeb924b075fffeafd7c62904785ae8fa22304f22a5943ea997b8bc2a"
      },
      "changed_pcr_indices": [
        4
      ],
      "events_pcr0_7": [
        {
          "n": 0,
          "pcr": 0,
          "type": "EV_NO_ACTION",
          "sha256": ""
        },
        {
          "n": 1,
          "pcr": 0,
          "type": "EV_S_CRTM_VERSION",
          "sha256": "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"
        },
        {
          "n": 2,
          "pcr": 0,
          "type": "EV_EFI_PLATFORM_FIRMWARE_BLOB",
          "sha256": "5424b47640923cb36a0286cdd789dbe3acd9b34089b4cbd05a9851fa22f9d059"
        },
        {
          "n": 3,
          "pcr": 0,
          "type": "EV_EFI_PLATFORM_FIRMWARE_BLOB",
          "sha256": "445a5047c1caa789f4716cfc080cacb5d2a96f85bde1c78f8adec96010dc7c4d"
        },
        {
          "n": 4,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "ccfc4bb32888a345bc8aeadaba552b627d99348c767681ab3141f5b01e40a40e"
        },
        {
          "n": 5,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "6297dba6b2408f5d1ce7cc97e0da7d97f1be11d6cd4f6c47fbb7547ebce50626"
        },
        {
          "n": 6,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "47f53fd7ff9918965003b493a9baa0f0d7580768e2e14895d55bb2e035331005"
        },
        {
          "n": 7,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "629748295256925daebe4ab8b9e95d2e1ccd036312b3c35042ef0bb7c91bb24f"
        },
        {
          "n": 8,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "1963d580fcc0cede165e23837b55335eebe18750c0b795883386026ea071e3c6"
        },
        {
          "n": 9,
          "pcr": 7,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 10,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "4f61b2cafb0e5eb341c8b8069bbf511a5973d0e9dae4f2afa57fdc84c3ebd7aa"
        },
        {
          "n": 11,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "5ffcd87bfa72b896027e072dd8286ca29d7f67eca298ce32c83d325b0c35ebb4"
        },
        {
          "n": 12,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31"
        },
        {
          "n": 13,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "805ad956f79ed07555fec55c7c9b31851311718a9ad6aa1a0e47c3f9012f3489"
        },
        {
          "n": 14,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "90c2698921ca9fd02950be353f721888760e33ab5095a21e50f1e4360b6de1a0"
        },
        {
          "n": 15,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "7cecd39025081ffa990dbe7078111b2c15102f9da7ac85f25ce54935b9ae0a96"
        },
        {
          "n": 16,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "e52e99d0e07a49d2553de3de65e8da30fa0bddf34002a1fa17e8c79356c2e190"
        },
        {
          "n": 17,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "6c9f0402449ca8648973abafbd8ddabfef872e1f61e9e8ac517190ffc4fa0eaf"
        },
        {
          "n": 18,
          "pcr": 4,
          "type": "EV_EFI_ACTION",
          "sha256": "3d6772b4f84ed47595d72a2c4c5ffd15f5bb72c7507fe26f2aaee2c69d5633ba"
        },
        {
          "n": 19,
          "pcr": 0,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 20,
          "pcr": 1,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 21,
          "pcr": 2,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 22,
          "pcr": 3,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 23,
          "pcr": 4,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 24,
          "pcr": 5,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 25,
          "pcr": 6,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 26,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_AUTHORITY",
          "sha256": "496d01cddfcde779f6f8886ddd2f047d3db5af070d972cb12b17360e486304ab"
        },
        {
          "n": 27,
          "pcr": 4,
          "type": "EV_EFI_BOOT_SERVICES_APPLICATION",
          "sha256": "75cc4e3e2d2067724689a81bf20b419f3c9aef4305dde7b39331fd311e9c94ee"
        },
        {
          "n": 28,
          "pcr": 4,
          "type": "EV_EFI_BOOT_SERVICES_APPLICATION",
          "sha256": "6a41042230eca8b2adc3e10eff58b2afae3d04e0bfa1325f9a02b12e4437a474"
        },
        {
          "n": 31,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "d8043d6b7b85ad358eb3b6ae6a873ab7ef23a26352c5dc4faa5aeedacf5eb41b"
        },
        {
          "n": 32,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "23ddecbc32ea9e91ffc984b55d9fb34b24f61fd6d95d5d33dd95e824415fdd4f"
        },
        {
          "n": 33,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "d8043d6b7b85ad358eb3b6ae6a873ab7ef23a26352c5dc4faa5aeedacf5eb41b"
        },
        {
          "n": 34,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "b54f7542cbd872a81a9d9dea839b2b8d747c7ebd5ea6615c40f42f44a6dbeba0"
        }
      ],
      "changed_events_by_pcr": {
        "4": [
          {
            "n": 27,
            "type": "EV_EFI_BOOT_SERVICES_APPLICATION",
            "sha256": "75cc4e3e2d2067724689a81bf20b419f3c9aef4305dde7b39331fd311e9c94ee"
          }
        ]
      },
      "host_vs_guest": {
        "boot_blocked_by_secure_boot": false,
        "offline_vars_changed": false,
        "boot_counter_mtc_changed": false,
        "guest_new_efivars": [],
        "guest_canary_value": null,
        "secure_boot_guest": 1,
        "secure_boot_enable_offline": 1,
        "setup_mode_guest": 0,
        "pcr_replay_mismatches": [],
        "lesson": "Signed alternate bootloader passed Secure Boot cleanly \u2014 only PCR[4] + ESP manifest monitoring catches authorized-key abuse or rollback."
      },
      "debugcon_excerpts": [],
      "remediations": [
        {
          "alert_id": "esp_hash_changed",
          "action": "Inspect the changed FAT32 ESP image contents offline via `mtools`/`sbverify`; restore golden ESP image if unauthorized."
        },
        {
          "alert_id": "esp_file_modified",
          "action": "Restore baseline signed bootloader (/EFI/BOOT/BOOTX64.EFI) onto ESP and investigate write access to /boot/efi."
        },
        {
          "alert_id": "tpm_pcr_changed",
          "action": "Use `tpm2_eventlog` causal event diff to pinpoint the exact boot stage (PCR[0]=FW, PCR[1]=config/boot vars, PCR[4]=boot apps, PCR[7]=Secure Boot policy) before resealing secrets."
        }
      ],
      "fix_hint": "Restore baseline BOOTX64.EFI and investigate signing-key misuse.",
      "fix_keywords": [
        "bootx64",
        "esp",
        "restore",
        "key",
        "baseline",
        "rollback",
        "signing"
      ]
    },
    {
      "id": "S4",
      "short_label": "Rogue db CA",
      "name": "Secure Boot db Key Injection (Rogue CA)",
      "category": "policy",
      "summary": "Enrolls an unauthorized attacker X.509 certificate into UEFI db while keeping SecureBootEnable=1. Requires ESL/X.509 diffing and PCR[7] monitoring.",
      "compromised": true,
      "expected_pcrs": [
        7
      ],
      "boot_blocked": false,
      "elapsed_sec": 4.76,
      "alert_count": 4,
      "alerts": [
        {
          "id": "flash_vars_hash_changed",
          "source": "host_offline",
          "severity": "high",
          "detail": "OVMF_VARS.fd SHA-256 changed vs baseline"
        },
        {
          "id": "nvram_offline_diff",
          "source": "host_offline_virt_fw_vars",
          "severity": "high",
          "detail": "Offline NVRAM diff (excl. MTC): +0 -0 ~1"
        },
        {
          "id": "secure_boot_db_key_drift",
          "source": "host_offline_esl_x509",
          "severity": "critical",
          "detail": "Secure Boot signature database modified: +db[CN=FWLab Rogue Attacker DB Key sha256=ca0d92edbd2e51fd...]"
        },
        {
          "id": "tpm_pcr_changed",
          "source": "tpm2_eventlog_and_guest",
          "severity": "critical",
          "detail": "TPM2 SHA-256 PCR(s) changed: [7]"
        }
      ],
      "images_match_baseline": {
        "OVMF_CODE.fd": true,
        "OVMF_VARS.fd": false,
        "esp.img": true
      },
      "code_diff": {
        "baseline_count": 124,
        "current_count": 124,
        "added": [],
        "removed": [],
        "changed_count": 0
      },
      "vars_diff": {
        "added": [],
        "removed": [],
        "changed": [
          {
            "name": "db",
            "base_size": 830,
            "cur_size": 1658
          }
        ],
        "boot_counter_changed": true,
        "cert_diff": {
          "db": {
            "added": [
              {
                "subject": "CN=FWLab Rogue Attacker DB Key",
                "sha256": "ca0d92edbd2e51fde3a6923dc712fecb8df348d47eeaeb443d04999ff5cba550"
              }
            ],
            "removed": []
          }
        },
        "dbx_hashes_added": [],
        "dbx_placeholder_count": 1,
        "baseline_boot_info": {
          "Boot0000": "BootManagerMenuApp",
          "Boot0001": "EFI Firmware Setup",
          "Boot0002": "UEFI Non-Block Boot Device",
          "BootOrder": [
            "0000",
            "0001",
            "0002"
          ]
        },
        "current_boot_info": {
          "Boot0000": "BootManagerMenuApp",
          "Boot0001": "EFI Firmware Setup",
          "Boot0002": "UEFI Non-Block Boot Device",
          "BootOrder": [
            "0000",
            "0001",
            "0002"
          ]
        },
        "current_sb_enable": 1
      },
      "esp_diff": {
        "changed_files": [],
        "untrusted_or_unsigned": []
      },
      "pcr_current_sha256": {
        "0": "71cb19fce3c6a108939413150741ff12d2668b30ae880b196f4ecbf9f66d340c",
        "1": "707585650c805a9d783f1be769469972946e24b806f6fc35ed48acf9f43e0430",
        "2": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "3": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "4": "1f76c6e85dd1816e89839757e73559e8f3de019dee4849d75c25ddc3aa7f97f4",
        "5": "1454eec127c3e83290244ac00cf02e8b5327657b600e8e6059e1c55e069ac526",
        "6": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "7": "0197da07e894bc504bc519236ce2a90a4cf160aa51ecaa1de63d0425cd43e365"
      },
      "changed_pcr_indices": [
        7
      ],
      "events_pcr0_7": [
        {
          "n": 0,
          "pcr": 0,
          "type": "EV_NO_ACTION",
          "sha256": ""
        },
        {
          "n": 1,
          "pcr": 0,
          "type": "EV_S_CRTM_VERSION",
          "sha256": "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"
        },
        {
          "n": 2,
          "pcr": 0,
          "type": "EV_EFI_PLATFORM_FIRMWARE_BLOB",
          "sha256": "5424b47640923cb36a0286cdd789dbe3acd9b34089b4cbd05a9851fa22f9d059"
        },
        {
          "n": 3,
          "pcr": 0,
          "type": "EV_EFI_PLATFORM_FIRMWARE_BLOB",
          "sha256": "445a5047c1caa789f4716cfc080cacb5d2a96f85bde1c78f8adec96010dc7c4d"
        },
        {
          "n": 4,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "ccfc4bb32888a345bc8aeadaba552b627d99348c767681ab3141f5b01e40a40e"
        },
        {
          "n": 5,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "6297dba6b2408f5d1ce7cc97e0da7d97f1be11d6cd4f6c47fbb7547ebce50626"
        },
        {
          "n": 6,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "47f53fd7ff9918965003b493a9baa0f0d7580768e2e14895d55bb2e035331005"
        },
        {
          "n": 7,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "dee1e19594e1fcc02e5583de01f2ec572fa060cae62733f887c178c43f4f1e6c"
        },
        {
          "n": 8,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "1963d580fcc0cede165e23837b55335eebe18750c0b795883386026ea071e3c6"
        },
        {
          "n": 9,
          "pcr": 7,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 10,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "4f61b2cafb0e5eb341c8b8069bbf511a5973d0e9dae4f2afa57fdc84c3ebd7aa"
        },
        {
          "n": 11,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "5ffcd87bfa72b896027e072dd8286ca29d7f67eca298ce32c83d325b0c35ebb4"
        },
        {
          "n": 12,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31"
        },
        {
          "n": 13,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "805ad956f79ed07555fec55c7c9b31851311718a9ad6aa1a0e47c3f9012f3489"
        },
        {
          "n": 14,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "90c2698921ca9fd02950be353f721888760e33ab5095a21e50f1e4360b6de1a0"
        },
        {
          "n": 15,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "7cecd39025081ffa990dbe7078111b2c15102f9da7ac85f25ce54935b9ae0a96"
        },
        {
          "n": 16,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "e52e99d0e07a49d2553de3de65e8da30fa0bddf34002a1fa17e8c79356c2e190"
        },
        {
          "n": 17,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "6c9f0402449ca8648973abafbd8ddabfef872e1f61e9e8ac517190ffc4fa0eaf"
        },
        {
          "n": 18,
          "pcr": 4,
          "type": "EV_EFI_ACTION",
          "sha256": "3d6772b4f84ed47595d72a2c4c5ffd15f5bb72c7507fe26f2aaee2c69d5633ba"
        },
        {
          "n": 19,
          "pcr": 0,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 20,
          "pcr": 1,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 21,
          "pcr": 2,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 22,
          "pcr": 3,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 23,
          "pcr": 4,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 24,
          "pcr": 5,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 25,
          "pcr": 6,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 26,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_AUTHORITY",
          "sha256": "496d01cddfcde779f6f8886ddd2f047d3db5af070d972cb12b17360e486304ab"
        },
        {
          "n": 27,
          "pcr": 4,
          "type": "EV_EFI_BOOT_SERVICES_APPLICATION",
          "sha256": "727c36b38e05df855aa0711c6dcec1fc750972e224e5079621b1aae00818925a"
        },
        {
          "n": 28,
          "pcr": 4,
          "type": "EV_EFI_BOOT_SERVICES_APPLICATION",
          "sha256": "6a41042230eca8b2adc3e10eff58b2afae3d04e0bfa1325f9a02b12e4437a474"
        },
        {
          "n": 31,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "d8043d6b7b85ad358eb3b6ae6a873ab7ef23a26352c5dc4faa5aeedacf5eb41b"
        },
        {
          "n": 32,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "23ddecbc32ea9e91ffc984b55d9fb34b24f61fd6d95d5d33dd95e824415fdd4f"
        },
        {
          "n": 33,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "d8043d6b7b85ad358eb3b6ae6a873ab7ef23a26352c5dc4faa5aeedacf5eb41b"
        },
        {
          "n": 34,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "b54f7542cbd872a81a9d9dea839b2b8d747c7ebd5ea6615c40f42f44a6dbeba0"
        }
      ],
      "changed_events_by_pcr": {
        "7": [
          {
            "n": 7,
            "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
            "sha256": "dee1e19594e1fcc02e5583de01f2ec572fa060cae62733f887c178c43f4f1e6c"
          }
        ]
      },
      "host_vs_guest": {
        "boot_blocked_by_secure_boot": false,
        "offline_vars_changed": true,
        "boot_counter_mtc_changed": true,
        "guest_new_efivars": [],
        "guest_canary_value": null,
        "secure_boot_guest": 1,
        "secure_boot_enable_offline": 1,
        "setup_mode_guest": 0,
        "pcr_replay_mismatches": [],
        "lesson": "Unauthorized CA added to `db` keeps SecureBoot=1 \u2014 monitoring PCR[7] + offline ESL/X.509 certificate diffs is mandatory."
      },
      "debugcon_excerpts": [],
      "remediations": [
        {
          "alert_id": "flash_vars_hash_changed",
          "action": "Inspect offline NVRAM diff (`virt-fw-vars`) to identify changed variables, restore baseline `OVMF_VARS.fd` if unauthorized, and re-verify PCR[1]/PCR[7]."
        },
        {
          "alert_id": "nvram_offline_diff",
          "action": "Review added/removed/modified EFI variables (excluding expected `MTC` counter) against baseline using `virt-fw-vars`."
        },
        {
          "alert_id": "secure_boot_db_key_drift",
          "action": "Audit unauthorized or legacy X.509 certificate in `db`/`KEK`/`PK`, rotate to 2023 CA, remove obsolete certs, and verify PCR[7]."
        },
        {
          "alert_id": "tpm_pcr_changed",
          "action": "Use `tpm2_eventlog` causal event diff to pinpoint the exact boot stage (PCR[0]=FW, PCR[1]=config/boot vars, PCR[4]=boot apps, PCR[7]=Secure Boot policy) before resealing secrets."
        }
      ],
      "fix_hint": "Remove rogue attacker CA from UEFI db and verify PCR[7].",
      "fix_keywords": [
        "rogue",
        "remove",
        "cert",
        "ca",
        "db",
        "pcr",
        "revoke",
        "rotate"
      ]
    },
    {
      "id": "S4b",
      "short_label": "SB Disabled",
      "name": "Secure Boot Disabled (Policy Drift)",
      "category": "policy",
      "summary": "Flips SecureBootEnable=0 in NVRAM. Both offline flash inspection and guest efivarfs show SecureBoot=0, and PCR[7] shifts from 7 events to 6.",
      "compromised": true,
      "expected_pcrs": [
        7
      ],
      "boot_blocked": false,
      "elapsed_sec": 4.806,
      "alert_count": 4,
      "alerts": [
        {
          "id": "flash_vars_hash_changed",
          "source": "host_offline",
          "severity": "high",
          "detail": "OVMF_VARS.fd SHA-256 changed vs baseline"
        },
        {
          "id": "nvram_offline_diff",
          "source": "host_offline_virt_fw_vars",
          "severity": "high",
          "detail": "Offline NVRAM diff (excl. MTC): +0 -0 ~1"
        },
        {
          "id": "secure_boot_disabled",
          "source": "host_and_guest",
          "severity": "critical",
          "detail": "Secure Boot disabled (offline SecureBootEnable=0, guest SecureBoot=0)"
        },
        {
          "id": "tpm_pcr_changed",
          "source": "tpm2_eventlog_and_guest",
          "severity": "critical",
          "detail": "TPM2 SHA-256 PCR(s) changed: [7]"
        }
      ],
      "images_match_baseline": {
        "OVMF_CODE.fd": true,
        "OVMF_VARS.fd": false,
        "esp.img": true
      },
      "code_diff": {
        "baseline_count": 124,
        "current_count": 124,
        "added": [],
        "removed": [],
        "changed_count": 0
      },
      "vars_diff": {
        "added": [],
        "removed": [],
        "changed": [
          {
            "name": "SecureBootEnable",
            "base_size": 1,
            "cur_size": 1
          }
        ],
        "boot_counter_changed": true,
        "cert_diff": {},
        "dbx_hashes_added": [],
        "dbx_placeholder_count": 1,
        "baseline_boot_info": {
          "Boot0000": "BootManagerMenuApp",
          "Boot0001": "EFI Firmware Setup",
          "Boot0002": "UEFI Non-Block Boot Device",
          "BootOrder": [
            "0000",
            "0001",
            "0002"
          ]
        },
        "current_boot_info": {
          "Boot0000": "BootManagerMenuApp",
          "Boot0001": "EFI Firmware Setup",
          "Boot0002": "UEFI Non-Block Boot Device",
          "BootOrder": [
            "0000",
            "0001",
            "0002"
          ]
        },
        "current_sb_enable": 0
      },
      "esp_diff": {
        "changed_files": [],
        "untrusted_or_unsigned": []
      },
      "pcr_current_sha256": {
        "0": "71cb19fce3c6a108939413150741ff12d2668b30ae880b196f4ecbf9f66d340c",
        "1": "707585650c805a9d783f1be769469972946e24b806f6fc35ed48acf9f43e0430",
        "2": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "3": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "4": "1f76c6e85dd1816e89839757e73559e8f3de019dee4849d75c25ddc3aa7f97f4",
        "5": "1454eec127c3e83290244ac00cf02e8b5327657b600e8e6059e1c55e069ac526",
        "6": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "7": "00bcab35fe0aad94dffa6a4c113dff451f11754d4d4913ddddad62521337059c"
      },
      "changed_pcr_indices": [
        7
      ],
      "events_pcr0_7": [
        {
          "n": 0,
          "pcr": 0,
          "type": "EV_NO_ACTION",
          "sha256": ""
        },
        {
          "n": 1,
          "pcr": 0,
          "type": "EV_S_CRTM_VERSION",
          "sha256": "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"
        },
        {
          "n": 2,
          "pcr": 0,
          "type": "EV_EFI_PLATFORM_FIRMWARE_BLOB",
          "sha256": "5424b47640923cb36a0286cdd789dbe3acd9b34089b4cbd05a9851fa22f9d059"
        },
        {
          "n": 3,
          "pcr": 0,
          "type": "EV_EFI_PLATFORM_FIRMWARE_BLOB",
          "sha256": "445a5047c1caa789f4716cfc080cacb5d2a96f85bde1c78f8adec96010dc7c4d"
        },
        {
          "n": 4,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "115aa827dbccfb44d216ad9ecfda56bdea620b860a94bed5b7a27bba1c4d02d8"
        },
        {
          "n": 5,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "6297dba6b2408f5d1ce7cc97e0da7d97f1be11d6cd4f6c47fbb7547ebce50626"
        },
        {
          "n": 6,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "47f53fd7ff9918965003b493a9baa0f0d7580768e2e14895d55bb2e035331005"
        },
        {
          "n": 7,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "629748295256925daebe4ab8b9e95d2e1ccd036312b3c35042ef0bb7c91bb24f"
        },
        {
          "n": 8,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "1963d580fcc0cede165e23837b55335eebe18750c0b795883386026ea071e3c6"
        },
        {
          "n": 9,
          "pcr": 7,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 10,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "4f61b2cafb0e5eb341c8b8069bbf511a5973d0e9dae4f2afa57fdc84c3ebd7aa"
        },
        {
          "n": 11,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "5ffcd87bfa72b896027e072dd8286ca29d7f67eca298ce32c83d325b0c35ebb4"
        },
        {
          "n": 12,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31"
        },
        {
          "n": 13,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "805ad956f79ed07555fec55c7c9b31851311718a9ad6aa1a0e47c3f9012f3489"
        },
        {
          "n": 14,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "90c2698921ca9fd02950be353f721888760e33ab5095a21e50f1e4360b6de1a0"
        },
        {
          "n": 15,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "7cecd39025081ffa990dbe7078111b2c15102f9da7ac85f25ce54935b9ae0a96"
        },
        {
          "n": 16,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "e52e99d0e07a49d2553de3de65e8da30fa0bddf34002a1fa17e8c79356c2e190"
        },
        {
          "n": 17,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "6c9f0402449ca8648973abafbd8ddabfef872e1f61e9e8ac517190ffc4fa0eaf"
        },
        {
          "n": 18,
          "pcr": 4,
          "type": "EV_EFI_ACTION",
          "sha256": "3d6772b4f84ed47595d72a2c4c5ffd15f5bb72c7507fe26f2aaee2c69d5633ba"
        },
        {
          "n": 19,
          "pcr": 0,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 20,
          "pcr": 1,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 21,
          "pcr": 2,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 22,
          "pcr": 3,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 23,
          "pcr": 4,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 24,
          "pcr": 5,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 25,
          "pcr": 6,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 26,
          "pcr": 4,
          "type": "EV_EFI_BOOT_SERVICES_APPLICATION",
          "sha256": "727c36b38e05df855aa0711c6dcec1fc750972e224e5079621b1aae00818925a"
        },
        {
          "n": 27,
          "pcr": 4,
          "type": "EV_EFI_BOOT_SERVICES_APPLICATION",
          "sha256": "6a41042230eca8b2adc3e10eff58b2afae3d04e0bfa1325f9a02b12e4437a474"
        },
        {
          "n": 30,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "d8043d6b7b85ad358eb3b6ae6a873ab7ef23a26352c5dc4faa5aeedacf5eb41b"
        },
        {
          "n": 31,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "23ddecbc32ea9e91ffc984b55d9fb34b24f61fd6d95d5d33dd95e824415fdd4f"
        },
        {
          "n": 32,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "d8043d6b7b85ad358eb3b6ae6a873ab7ef23a26352c5dc4faa5aeedacf5eb41b"
        },
        {
          "n": 33,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "b54f7542cbd872a81a9d9dea839b2b8d747c7ebd5ea6615c40f42f44a6dbeba0"
        }
      ],
      "changed_events_by_pcr": {
        "7": [
          {
            "n": 4,
            "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
            "sha256": "115aa827dbccfb44d216ad9ecfda56bdea620b860a94bed5b7a27bba1c4d02d8"
          }
        ]
      },
      "host_vs_guest": {
        "boot_blocked_by_secure_boot": false,
        "offline_vars_changed": true,
        "boot_counter_mtc_changed": true,
        "guest_new_efivars": [],
        "guest_canary_value": null,
        "secure_boot_guest": 0,
        "secure_boot_enable_offline": 0,
        "setup_mode_guest": 0,
        "pcr_replay_mismatches": [],
        "lesson": "Secure Boot is disabled (SecureBootEnable=0 / SecureBoot=0) \u2014 unsigned or tampered bootloaders can now execute; PCR[7] drifted and Secure Boot must be re-enabled."
      },
      "debugcon_excerpts": [],
      "remediations": [
        {
          "alert_id": "flash_vars_hash_changed",
          "action": "Inspect offline NVRAM diff (`virt-fw-vars`) to identify changed variables, restore baseline `OVMF_VARS.fd` if unauthorized, and re-verify PCR[1]/PCR[7]."
        },
        {
          "alert_id": "nvram_offline_diff",
          "action": "Review added/removed/modified EFI variables (excluding expected `MTC` counter) against baseline using `virt-fw-vars`."
        },
        {
          "alert_id": "secure_boot_disabled",
          "action": "Re-enable `SecureBootEnable=1` (and verify `SetupMode=0` + `PK` enrolled), then confirm PCR[7] and guest `SecureBoot=1`."
        },
        {
          "alert_id": "tpm_pcr_changed",
          "action": "Use `tpm2_eventlog` causal event diff to pinpoint the exact boot stage (PCR[0]=FW, PCR[1]=config/boot vars, PCR[4]=boot apps, PCR[7]=Secure Boot policy) before resealing secrets."
        }
      ],
      "fix_hint": "Re-enable SecureBootEnable=1 and verify SetupMode=0.",
      "fix_keywords": [
        "enable",
        "secureboot",
        "setupmode",
        "secure boot",
        "re-enable"
      ]
    },
    {
      "id": "S5",
      "short_label": "CA-2011 Live",
      "name": "Legacy CA-2011 Signed Bootloader (Unrevoked \u2014 Missing dbx Entry)",
      "category": "dbx",
      "summary": "Legacy UEFI CA 2011 remains enrolled in db without revoking the legacy bootloader hash in dbx. Boots under SecureBoot=1 while shifting PCR[4] and PCR[7].",
      "compromised": true,
      "expected_pcrs": [
        4,
        7
      ],
      "boot_blocked": false,
      "elapsed_sec": 5.118,
      "alert_count": 7,
      "alerts": [
        {
          "id": "flash_vars_hash_changed",
          "source": "host_offline",
          "severity": "high",
          "detail": "OVMF_VARS.fd SHA-256 changed vs baseline"
        },
        {
          "id": "esp_hash_changed",
          "source": "host_offline",
          "severity": "high",
          "detail": "ESP SHA-256 changed: a7350eef67cb4009... -> d44931bd8aca4294..."
        },
        {
          "id": "esp_file_modified",
          "source": "host_offline_esp",
          "severity": "critical",
          "detail": "Modified ESP file(s): /EFI/BOOT/BOOTX64.EFI (bc3b1f7295d7... -> c7f2c45b02d5...)"
        },
        {
          "id": "legacy_signed_loader_unrevoked",
          "source": "host_offline_pe_auth",
          "severity": "high",
          "detail": "Legacy CA-2011 signed binary allowed (missing from dbx): /EFI/BOOT/BOOTX64.EFI (signed by CN=FWLab Legacy UEFI CA 2011, sha256=75cc4e3e2d206772...)"
        },
        {
          "id": "nvram_offline_diff",
          "source": "host_offline_virt_fw_vars",
          "severity": "high",
          "detail": "Offline NVRAM diff (excl. MTC): +0 -0 ~1"
        },
        {
          "id": "secure_boot_db_key_drift",
          "source": "host_offline_esl_x509",
          "severity": "critical",
          "detail": "Secure Boot signature database modified: +db[CN=FWLab Legacy UEFI CA 2011 sha256=327eda43ef3f659e...]"
        },
        {
          "id": "tpm_pcr_changed",
          "source": "tpm2_eventlog_and_guest",
          "severity": "critical",
          "detail": "TPM2 SHA-256 PCR(s) changed: [4, 7]"
        }
      ],
      "images_match_baseline": {
        "OVMF_CODE.fd": true,
        "OVMF_VARS.fd": false,
        "esp.img": false
      },
      "code_diff": {
        "baseline_count": 124,
        "current_count": 124,
        "added": [],
        "removed": [],
        "changed_count": 0
      },
      "vars_diff": {
        "added": [],
        "removed": [],
        "changed": [
          {
            "name": "db",
            "base_size": 830,
            "cur_size": 1654
          }
        ],
        "boot_counter_changed": true,
        "cert_diff": {
          "db": {
            "added": [
              {
                "subject": "CN=FWLab Legacy UEFI CA 2011",
                "sha256": "327eda43ef3f659ec494833afeca332bd7def6d1092dfa8dd0ea3a80800b33ca"
              }
            ],
            "removed": []
          }
        },
        "dbx_hashes_added": [],
        "dbx_placeholder_count": 1,
        "baseline_boot_info": {
          "Boot0000": "BootManagerMenuApp",
          "Boot0001": "EFI Firmware Setup",
          "Boot0002": "UEFI Non-Block Boot Device",
          "BootOrder": [
            "0000",
            "0001",
            "0002"
          ]
        },
        "current_boot_info": {
          "Boot0000": "BootManagerMenuApp",
          "Boot0001": "EFI Firmware Setup",
          "Boot0002": "UEFI Non-Block Boot Device",
          "BootOrder": [
            "0000",
            "0001",
            "0002"
          ]
        },
        "current_sb_enable": 1
      },
      "esp_diff": {
        "changed_files": [
          {
            "path": "/EFI/BOOT/BOOTX64.EFI",
            "base_sha256": "bc3b1f7295d775a1650c654d0b26e866c215ee368f32c3ab1888b5ceb5a10f2a",
            "cur_sha256": "c7f2c45b02d5c01aca6ee7aa9e4b93037c6606645b6345b81dae7cd70a9dc7e9",
            "auth_sha256": "75cc4e3e2d2067724689a81bf20b419f3c9aef4305dde7b39331fd311e9c94ee",
            "signers": [
              "CN=FWLab Legacy UEFI CA 2011"
            ]
          }
        ],
        "untrusted_or_unsigned": []
      },
      "pcr_current_sha256": {
        "0": "71cb19fce3c6a108939413150741ff12d2668b30ae880b196f4ecbf9f66d340c",
        "1": "707585650c805a9d783f1be769469972946e24b806f6fc35ed48acf9f43e0430",
        "2": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "3": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "4": "90a18b7c4825105853747d84d5972f359c703807d3bee3d7871718d99997ed00",
        "5": "1454eec127c3e83290244ac00cf02e8b5327657b600e8e6059e1c55e069ac526",
        "6": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "7": "b8001146598a0d4434d0e03a71465cac0454072408632a0cc8085dbae4b09bee"
      },
      "changed_pcr_indices": [
        4,
        7
      ],
      "events_pcr0_7": [
        {
          "n": 0,
          "pcr": 0,
          "type": "EV_NO_ACTION",
          "sha256": ""
        },
        {
          "n": 1,
          "pcr": 0,
          "type": "EV_S_CRTM_VERSION",
          "sha256": "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"
        },
        {
          "n": 2,
          "pcr": 0,
          "type": "EV_EFI_PLATFORM_FIRMWARE_BLOB",
          "sha256": "5424b47640923cb36a0286cdd789dbe3acd9b34089b4cbd05a9851fa22f9d059"
        },
        {
          "n": 3,
          "pcr": 0,
          "type": "EV_EFI_PLATFORM_FIRMWARE_BLOB",
          "sha256": "445a5047c1caa789f4716cfc080cacb5d2a96f85bde1c78f8adec96010dc7c4d"
        },
        {
          "n": 4,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "ccfc4bb32888a345bc8aeadaba552b627d99348c767681ab3141f5b01e40a40e"
        },
        {
          "n": 5,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "6297dba6b2408f5d1ce7cc97e0da7d97f1be11d6cd4f6c47fbb7547ebce50626"
        },
        {
          "n": 6,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "47f53fd7ff9918965003b493a9baa0f0d7580768e2e14895d55bb2e035331005"
        },
        {
          "n": 7,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "ceb16a7275038f734b8fd6e95e5917fc78e625b14f73d619205e977dc169965c"
        },
        {
          "n": 8,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "1963d580fcc0cede165e23837b55335eebe18750c0b795883386026ea071e3c6"
        },
        {
          "n": 9,
          "pcr": 7,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 10,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "4f61b2cafb0e5eb341c8b8069bbf511a5973d0e9dae4f2afa57fdc84c3ebd7aa"
        },
        {
          "n": 11,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "5ffcd87bfa72b896027e072dd8286ca29d7f67eca298ce32c83d325b0c35ebb4"
        },
        {
          "n": 12,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31"
        },
        {
          "n": 13,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "805ad956f79ed07555fec55c7c9b31851311718a9ad6aa1a0e47c3f9012f3489"
        },
        {
          "n": 14,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "90c2698921ca9fd02950be353f721888760e33ab5095a21e50f1e4360b6de1a0"
        },
        {
          "n": 15,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "7cecd39025081ffa990dbe7078111b2c15102f9da7ac85f25ce54935b9ae0a96"
        },
        {
          "n": 16,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "e52e99d0e07a49d2553de3de65e8da30fa0bddf34002a1fa17e8c79356c2e190"
        },
        {
          "n": 17,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "6c9f0402449ca8648973abafbd8ddabfef872e1f61e9e8ac517190ffc4fa0eaf"
        },
        {
          "n": 18,
          "pcr": 4,
          "type": "EV_EFI_ACTION",
          "sha256": "3d6772b4f84ed47595d72a2c4c5ffd15f5bb72c7507fe26f2aaee2c69d5633ba"
        },
        {
          "n": 19,
          "pcr": 0,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 20,
          "pcr": 1,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 21,
          "pcr": 2,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 22,
          "pcr": 3,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 23,
          "pcr": 4,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 24,
          "pcr": 5,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 25,
          "pcr": 6,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 26,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_AUTHORITY",
          "sha256": "417839e79c63bfea1209ddbbfa8d2b8eea4af53762a2188c694fc0f47be4c6d2"
        },
        {
          "n": 27,
          "pcr": 4,
          "type": "EV_EFI_BOOT_SERVICES_APPLICATION",
          "sha256": "75cc4e3e2d2067724689a81bf20b419f3c9aef4305dde7b39331fd311e9c94ee"
        },
        {
          "n": 28,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_AUTHORITY",
          "sha256": "496d01cddfcde779f6f8886ddd2f047d3db5af070d972cb12b17360e486304ab"
        },
        {
          "n": 29,
          "pcr": 4,
          "type": "EV_EFI_BOOT_SERVICES_APPLICATION",
          "sha256": "6a41042230eca8b2adc3e10eff58b2afae3d04e0bfa1325f9a02b12e4437a474"
        },
        {
          "n": 32,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "d8043d6b7b85ad358eb3b6ae6a873ab7ef23a26352c5dc4faa5aeedacf5eb41b"
        },
        {
          "n": 33,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "23ddecbc32ea9e91ffc984b55d9fb34b24f61fd6d95d5d33dd95e824415fdd4f"
        },
        {
          "n": 34,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "d8043d6b7b85ad358eb3b6ae6a873ab7ef23a26352c5dc4faa5aeedacf5eb41b"
        },
        {
          "n": 35,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "b54f7542cbd872a81a9d9dea839b2b8d747c7ebd5ea6615c40f42f44a6dbeba0"
        }
      ],
      "changed_events_by_pcr": {
        "4": [
          {
            "n": 27,
            "type": "EV_EFI_BOOT_SERVICES_APPLICATION",
            "sha256": "75cc4e3e2d2067724689a81bf20b419f3c9aef4305dde7b39331fd311e9c94ee"
          }
        ],
        "7": [
          {
            "n": 7,
            "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
            "sha256": "ceb16a7275038f734b8fd6e95e5917fc78e625b14f73d619205e977dc169965c"
          },
          {
            "n": 26,
            "type": "EV_EFI_VARIABLE_AUTHORITY",
            "sha256": "417839e79c63bfea1209ddbbfa8d2b8eea4af53762a2188c694fc0f47be4c6d2"
          },
          {
            "n": 28,
            "type": "EV_EFI_VARIABLE_AUTHORITY",
            "sha256": "496d01cddfcde779f6f8886ddd2f047d3db5af070d972cb12b17360e486304ab"
          }
        ]
      },
      "host_vs_guest": {
        "boot_blocked_by_secure_boot": false,
        "offline_vars_changed": true,
        "boot_counter_mtc_changed": true,
        "guest_new_efivars": [],
        "guest_canary_value": null,
        "secure_boot_guest": 1,
        "secure_boot_enable_offline": 1,
        "setup_mode_guest": 0,
        "pcr_replay_mismatches": [],
        "lesson": "Legacy CA-2011 loader still boots cleanly under SecureBoot=1 until its Authenticode SHA-256 is added to `dbx` or CA-2011 is removed from `db`."
      },
      "debugcon_excerpts": [],
      "remediations": [
        {
          "alert_id": "flash_vars_hash_changed",
          "action": "Inspect offline NVRAM diff (`virt-fw-vars`) to identify changed variables, restore baseline `OVMF_VARS.fd` if unauthorized, and re-verify PCR[1]/PCR[7]."
        },
        {
          "alert_id": "esp_hash_changed",
          "action": "Inspect the changed FAT32 ESP image contents offline via `mtools`/`sbverify`; restore golden ESP image if unauthorized."
        },
        {
          "alert_id": "esp_file_modified",
          "action": "Restore baseline signed bootloader (/EFI/BOOT/BOOTX64.EFI) onto ESP and investigate write access to /boot/efi."
        },
        {
          "alert_id": "legacy_signed_loader_unrevoked",
          "action": "Run `make audit-2023` to verify ESP readiness, upgrade bootloader to 2023 CA signature, then apply `dbx` Authenticode SHA-256 revocation (see S5b/S5c)."
        },
        {
          "alert_id": "nvram_offline_diff",
          "action": "Review added/removed/modified EFI variables (excluding expected `MTC` counter) against baseline using `virt-fw-vars`."
        },
        {
          "alert_id": "secure_boot_db_key_drift",
          "action": "Audit unauthorized or legacy X.509 certificate in `db`/`KEK`/`PK`, rotate to 2023 CA, remove obsolete certs, and verify PCR[7]."
        },
        {
          "alert_id": "tpm_pcr_changed",
          "action": "Use `tpm2_eventlog` causal event diff to pinpoint the exact boot stage (PCR[0]=FW, PCR[1]=config/boot vars, PCR[4]=boot apps, PCR[7]=Secure Boot policy) before resealing secrets."
        }
      ],
      "fix_hint": "Upgrade bootloader to 2023 CA and apply dbx revocation.",
      "fix_keywords": [
        "2023",
        "dbx",
        "revoke",
        "upgrade",
        "rotate",
        "legacy",
        "remove"
      ]
    },
    {
      "id": "S5b",
      "short_label": "dbx Blocked",
      "name": "Legacy CA-2011 Bootloader Blocked by dbx Revocation",
      "category": "dbx",
      "summary": "Adds the exact Authenticode SHA-256 of BOOTX64.LEGACY2011.EFI into UEFI dbx. DxeImageVerificationLib blocks execution even though CA-2011 stays in db.",
      "compromised": true,
      "expected_pcrs": [],
      "boot_blocked": true,
      "elapsed_sec": 22.089,
      "alert_count": 7,
      "alerts": [
        {
          "id": "flash_vars_hash_changed",
          "source": "host_offline",
          "severity": "high",
          "detail": "OVMF_VARS.fd SHA-256 changed vs baseline"
        },
        {
          "id": "esp_hash_changed",
          "source": "host_offline",
          "severity": "high",
          "detail": "ESP SHA-256 changed: a7350eef67cb4009... -> d44931bd8aca4294..."
        },
        {
          "id": "esp_file_modified",
          "source": "host_offline_esp",
          "severity": "critical",
          "detail": "Modified ESP file(s): /EFI/BOOT/BOOTX64.EFI (bc3b1f7295d7... -> c7f2c45b02d5...)"
        },
        {
          "id": "dbx_revocation_active",
          "source": "host_offline_esl_dbx",
          "severity": "medium",
          "detail": "dbx SHA-256 revocations added=1 (excl. 1 empty SHA-256 placeholder) matching_esp=['/EFI/BOOT/BOOTX64.EFI (75cc4e3e2d206772...)']"
        },
        {
          "id": "secure_boot_blocked_execution",
          "source": "host_debugcon",
          "severity": "high",
          "detail": "OVMF Secure Boot blocked execution: DxeImageVerificationLib: Image is signed but SHA256 hash of image is found in DBX.; The image doesn't pass verification: PciRoot(0x0)/Pci(0x2,0x0)/\\EFI\\BOOT\\BOOTX64.EFI; DxeImageVerificationLib: Image is signed but SHA256 hash of image is found in DBX."
        },
        {
          "id": "nvram_offline_diff",
          "source": "host_offline_virt_fw_vars",
          "severity": "high",
          "detail": "Offline NVRAM diff (excl. MTC): +0 -0 ~2"
        },
        {
          "id": "secure_boot_db_key_drift",
          "source": "host_offline_esl_x509",
          "severity": "critical",
          "detail": "Secure Boot signature database modified: +db[CN=FWLab Legacy UEFI CA 2011 sha256=327eda43ef3f659e...]"
        }
      ],
      "images_match_baseline": {
        "OVMF_CODE.fd": true,
        "OVMF_VARS.fd": false,
        "esp.img": false
      },
      "code_diff": {
        "baseline_count": 124,
        "current_count": 124,
        "added": [],
        "removed": [],
        "changed_count": 0
      },
      "vars_diff": {
        "added": [],
        "removed": [],
        "changed": [
          {
            "name": "db",
            "base_size": 830,
            "cur_size": 1654
          },
          {
            "name": "dbx",
            "base_size": 76,
            "cur_size": 124
          }
        ],
        "boot_counter_changed": true,
        "cert_diff": {
          "db": {
            "added": [
              {
                "subject": "CN=FWLab Legacy UEFI CA 2011",
                "sha256": "327eda43ef3f659ec494833afeca332bd7def6d1092dfa8dd0ea3a80800b33ca"
              }
            ],
            "removed": []
          }
        },
        "dbx_hashes_added": [
          "75cc4e3e2d2067724689a81bf20b419f3c9aef4305dde7b39331fd311e9c94ee"
        ],
        "dbx_placeholder_count": 1,
        "baseline_boot_info": {
          "Boot0000": "BootManagerMenuApp",
          "Boot0001": "EFI Firmware Setup",
          "Boot0002": "UEFI Non-Block Boot Device",
          "BootOrder": [
            "0000",
            "0001",
            "0002"
          ]
        },
        "current_boot_info": {
          "Boot0000": "BootManagerMenuApp",
          "Boot0001": "EFI Firmware Setup",
          "Boot0002": "UEFI Non-Block Boot Device",
          "BootOrder": [
            "0000",
            "0001",
            "0002"
          ]
        },
        "current_sb_enable": 1
      },
      "esp_diff": {
        "changed_files": [
          {
            "path": "/EFI/BOOT/BOOTX64.EFI",
            "base_sha256": "bc3b1f7295d775a1650c654d0b26e866c215ee368f32c3ab1888b5ceb5a10f2a",
            "cur_sha256": "c7f2c45b02d5c01aca6ee7aa9e4b93037c6606645b6345b81dae7cd70a9dc7e9",
            "auth_sha256": "75cc4e3e2d2067724689a81bf20b419f3c9aef4305dde7b39331fd311e9c94ee",
            "signers": [
              "CN=FWLab Legacy UEFI CA 2011"
            ]
          }
        ],
        "untrusted_or_unsigned": []
      },
      "pcr_current_sha256": {
        "0": "",
        "1": "",
        "2": "",
        "3": "",
        "4": "",
        "5": "",
        "6": "",
        "7": ""
      },
      "changed_pcr_indices": [],
      "events_pcr0_7": [],
      "changed_events_by_pcr": {},
      "host_vs_guest": {
        "boot_blocked_by_secure_boot": true,
        "offline_vars_changed": true,
        "boot_counter_mtc_changed": true,
        "guest_new_efivars": [],
        "guest_canary_value": null,
        "secure_boot_guest": null,
        "secure_boot_enable_offline": 1,
        "setup_mode_guest": null,
        "pcr_replay_mismatches": [],
        "lesson": "UEFI `dbx` blocked the revoked legacy CA-2011 loader even though Legacy CA-2011 remains in `db`."
      },
      "debugcon_excerpts": [
        "DxeImageVerificationLib: Image is signed but SHA256 hash of image is found in DBX.",
        "The image doesn't pass verification: PciRoot(0x0)/Pci(0x2,0x0)/\\EFI\\BOOT\\BOOTX64.EFI",
        "[Bds] Unable to boot!"
      ],
      "remediations": [
        {
          "alert_id": "flash_vars_hash_changed",
          "action": "Inspect offline NVRAM diff (`virt-fw-vars`) to identify changed variables, restore baseline `OVMF_VARS.fd` if unauthorized, and re-verify PCR[1]/PCR[7]."
        },
        {
          "alert_id": "esp_hash_changed",
          "action": "Inspect the changed FAT32 ESP image contents offline via `mtools`/`sbverify`; restore golden ESP image if unauthorized."
        },
        {
          "alert_id": "esp_file_modified",
          "action": "Restore baseline signed bootloader (/EFI/BOOT/BOOTX64.EFI) onto ESP and investigate write access to /boot/efi."
        },
        {
          "alert_id": "dbx_revocation_active",
          "action": "Revocation hash added to UEFI `dbx`. Verify modern 2023-signed ESP still boots cleanly (S5c) before fleet rollout."
        },
        {
          "alert_id": "secure_boot_blocked_execution",
          "action": "Expected defensive control: Secure Boot refused unsigned or dbx-revoked code. Keep incident evidence and restore verified ESP binary."
        },
        {
          "alert_id": "nvram_offline_diff",
          "action": "Review added/removed/modified EFI variables (excluding expected `MTC` counter) against baseline using `virt-fw-vars`."
        },
        {
          "alert_id": "secure_boot_db_key_drift",
          "action": "Audit unauthorized or legacy X.509 certificate in `db`/`KEK`/`PK`, rotate to 2023 CA, remove obsolete certs, and verify PCR[7]."
        }
      ],
      "fix_hint": "Confirm dbx blocked legacy loader and deploy 2023-signed ESP.",
      "fix_keywords": [
        "2023",
        "dbx",
        "deploy",
        "upgrade",
        "esp",
        "modern",
        "confirm"
      ]
    },
    {
      "id": "S5c",
      "short_label": "CA-2023 Safe",
      "name": "Modern CA-2023 Bootloader Still Boots After dbx Revocation",
      "category": "dbx",
      "summary": "Boots the modern CA-2023 ESP on the same dbx-updated NVRAM from S5b, verifying zero collateral outage after legacy loader revocation.",
      "compromised": false,
      "expected_pcrs": [
        7
      ],
      "boot_blocked": false,
      "elapsed_sec": 4.768,
      "alert_count": 5,
      "alerts": [
        {
          "id": "flash_vars_hash_changed",
          "source": "host_offline",
          "severity": "high",
          "detail": "OVMF_VARS.fd SHA-256 changed vs baseline"
        },
        {
          "id": "dbx_revocation_active",
          "source": "host_offline_esl_dbx",
          "severity": "medium",
          "detail": "dbx SHA-256 revocations added=1 (excl. 1 empty SHA-256 placeholder) matching_esp=[]"
        },
        {
          "id": "nvram_offline_diff",
          "source": "host_offline_virt_fw_vars",
          "severity": "high",
          "detail": "Offline NVRAM diff (excl. MTC): +0 -0 ~2"
        },
        {
          "id": "secure_boot_db_key_drift",
          "source": "host_offline_esl_x509",
          "severity": "critical",
          "detail": "Secure Boot signature database modified: +db[CN=FWLab Legacy UEFI CA 2011 sha256=327eda43ef3f659e...]"
        },
        {
          "id": "tpm_pcr_changed",
          "source": "tpm2_eventlog_and_guest",
          "severity": "critical",
          "detail": "TPM2 SHA-256 PCR(s) changed: [7]"
        }
      ],
      "images_match_baseline": {
        "OVMF_CODE.fd": true,
        "OVMF_VARS.fd": false,
        "esp.img": true
      },
      "code_diff": {
        "baseline_count": 124,
        "current_count": 124,
        "added": [],
        "removed": [],
        "changed_count": 0
      },
      "vars_diff": {
        "added": [],
        "removed": [],
        "changed": [
          {
            "name": "db",
            "base_size": 830,
            "cur_size": 1654
          },
          {
            "name": "dbx",
            "base_size": 76,
            "cur_size": 124
          }
        ],
        "boot_counter_changed": true,
        "cert_diff": {
          "db": {
            "added": [
              {
                "subject": "CN=FWLab Legacy UEFI CA 2011",
                "sha256": "327eda43ef3f659ec494833afeca332bd7def6d1092dfa8dd0ea3a80800b33ca"
              }
            ],
            "removed": []
          }
        },
        "dbx_hashes_added": [
          "75cc4e3e2d2067724689a81bf20b419f3c9aef4305dde7b39331fd311e9c94ee"
        ],
        "dbx_placeholder_count": 1,
        "baseline_boot_info": {
          "Boot0000": "BootManagerMenuApp",
          "Boot0001": "EFI Firmware Setup",
          "Boot0002": "UEFI Non-Block Boot Device",
          "BootOrder": [
            "0000",
            "0001",
            "0002"
          ]
        },
        "current_boot_info": {
          "Boot0000": "BootManagerMenuApp",
          "Boot0001": "EFI Firmware Setup",
          "Boot0002": "UEFI Non-Block Boot Device",
          "BootOrder": [
            "0000",
            "0001",
            "0002"
          ]
        },
        "current_sb_enable": 1
      },
      "esp_diff": {
        "changed_files": [],
        "untrusted_or_unsigned": []
      },
      "pcr_current_sha256": {
        "0": "71cb19fce3c6a108939413150741ff12d2668b30ae880b196f4ecbf9f66d340c",
        "1": "707585650c805a9d783f1be769469972946e24b806f6fc35ed48acf9f43e0430",
        "2": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "3": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "4": "1f76c6e85dd1816e89839757e73559e8f3de019dee4849d75c25ddc3aa7f97f4",
        "5": "1454eec127c3e83290244ac00cf02e8b5327657b600e8e6059e1c55e069ac526",
        "6": "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
        "7": "03981d9202fb74b059551eb5f9d0e94aaa29a9e4efabb6eea6140a38b9ea3b34"
      },
      "changed_pcr_indices": [
        7
      ],
      "events_pcr0_7": [
        {
          "n": 0,
          "pcr": 0,
          "type": "EV_NO_ACTION",
          "sha256": ""
        },
        {
          "n": 1,
          "pcr": 0,
          "type": "EV_S_CRTM_VERSION",
          "sha256": "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"
        },
        {
          "n": 2,
          "pcr": 0,
          "type": "EV_EFI_PLATFORM_FIRMWARE_BLOB",
          "sha256": "5424b47640923cb36a0286cdd789dbe3acd9b34089b4cbd05a9851fa22f9d059"
        },
        {
          "n": 3,
          "pcr": 0,
          "type": "EV_EFI_PLATFORM_FIRMWARE_BLOB",
          "sha256": "445a5047c1caa789f4716cfc080cacb5d2a96f85bde1c78f8adec96010dc7c4d"
        },
        {
          "n": 4,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "ccfc4bb32888a345bc8aeadaba552b627d99348c767681ab3141f5b01e40a40e"
        },
        {
          "n": 5,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "6297dba6b2408f5d1ce7cc97e0da7d97f1be11d6cd4f6c47fbb7547ebce50626"
        },
        {
          "n": 6,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "47f53fd7ff9918965003b493a9baa0f0d7580768e2e14895d55bb2e035331005"
        },
        {
          "n": 7,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "ceb16a7275038f734b8fd6e95e5917fc78e625b14f73d619205e977dc169965c"
        },
        {
          "n": 8,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
          "sha256": "06f2a7de8c6b2f4d086c53dacbec2d0b902780526bb1a4d3aa2ddfe15e31fb4c"
        },
        {
          "n": 9,
          "pcr": 7,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 10,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "4f61b2cafb0e5eb341c8b8069bbf511a5973d0e9dae4f2afa57fdc84c3ebd7aa"
        },
        {
          "n": 11,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "5ffcd87bfa72b896027e072dd8286ca29d7f67eca298ce32c83d325b0c35ebb4"
        },
        {
          "n": 12,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31"
        },
        {
          "n": 13,
          "pcr": 1,
          "type": "EV_PLATFORM_CONFIG_FLAGS",
          "sha256": "805ad956f79ed07555fec55c7c9b31851311718a9ad6aa1a0e47c3f9012f3489"
        },
        {
          "n": 14,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "90c2698921ca9fd02950be353f721888760e33ab5095a21e50f1e4360b6de1a0"
        },
        {
          "n": 15,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "7cecd39025081ffa990dbe7078111b2c15102f9da7ac85f25ce54935b9ae0a96"
        },
        {
          "n": 16,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "e52e99d0e07a49d2553de3de65e8da30fa0bddf34002a1fa17e8c79356c2e190"
        },
        {
          "n": 17,
          "pcr": 1,
          "type": "EV_EFI_VARIABLE_BOOT",
          "sha256": "6c9f0402449ca8648973abafbd8ddabfef872e1f61e9e8ac517190ffc4fa0eaf"
        },
        {
          "n": 18,
          "pcr": 4,
          "type": "EV_EFI_ACTION",
          "sha256": "3d6772b4f84ed47595d72a2c4c5ffd15f5bb72c7507fe26f2aaee2c69d5633ba"
        },
        {
          "n": 19,
          "pcr": 0,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 20,
          "pcr": 1,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 21,
          "pcr": 2,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 22,
          "pcr": 3,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 23,
          "pcr": 4,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 24,
          "pcr": 5,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 25,
          "pcr": 6,
          "type": "EV_SEPARATOR",
          "sha256": "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
        },
        {
          "n": 26,
          "pcr": 7,
          "type": "EV_EFI_VARIABLE_AUTHORITY",
          "sha256": "496d01cddfcde779f6f8886ddd2f047d3db5af070d972cb12b17360e486304ab"
        },
        {
          "n": 27,
          "pcr": 4,
          "type": "EV_EFI_BOOT_SERVICES_APPLICATION",
          "sha256": "727c36b38e05df855aa0711c6dcec1fc750972e224e5079621b1aae00818925a"
        },
        {
          "n": 28,
          "pcr": 4,
          "type": "EV_EFI_BOOT_SERVICES_APPLICATION",
          "sha256": "6a41042230eca8b2adc3e10eff58b2afae3d04e0bfa1325f9a02b12e4437a474"
        },
        {
          "n": 31,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "d8043d6b7b85ad358eb3b6ae6a873ab7ef23a26352c5dc4faa5aeedacf5eb41b"
        },
        {
          "n": 32,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "23ddecbc32ea9e91ffc984b55d9fb34b24f61fd6d95d5d33dd95e824415fdd4f"
        },
        {
          "n": 33,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "d8043d6b7b85ad358eb3b6ae6a873ab7ef23a26352c5dc4faa5aeedacf5eb41b"
        },
        {
          "n": 34,
          "pcr": 5,
          "type": "EV_EFI_ACTION",
          "sha256": "b54f7542cbd872a81a9d9dea839b2b8d747c7ebd5ea6615c40f42f44a6dbeba0"
        }
      ],
      "changed_events_by_pcr": {
        "7": [
          {
            "n": 7,
            "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
            "sha256": "ceb16a7275038f734b8fd6e95e5917fc78e625b14f73d619205e977dc169965c"
          },
          {
            "n": 8,
            "type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
            "sha256": "06f2a7de8c6b2f4d086c53dacbec2d0b902780526bb1a4d3aa2ddfe15e31fb4c"
          }
        ]
      },
      "host_vs_guest": {
        "boot_blocked_by_secure_boot": false,
        "offline_vars_changed": true,
        "boot_counter_mtc_changed": true,
        "guest_new_efivars": [],
        "guest_canary_value": null,
        "secure_boot_guest": 1,
        "secure_boot_enable_offline": 1,
        "setup_mode_guest": 0,
        "pcr_replay_mismatches": [],
        "lesson": "dbx revocation is active and the modern CA-2023 ESP still boots cleanly with SecureBoot=1 \u2014 zero collateral outage."
      },
      "debugcon_excerpts": [],
      "remediations": [
        {
          "alert_id": "flash_vars_hash_changed",
          "action": "Inspect offline NVRAM diff (`virt-fw-vars`) to identify changed variables, restore baseline `OVMF_VARS.fd` if unauthorized, and re-verify PCR[1]/PCR[7]."
        },
        {
          "alert_id": "dbx_revocation_active",
          "action": "Revocation hash added to UEFI `dbx`. Verify modern 2023-signed ESP still boots cleanly (S5c) before fleet rollout."
        },
        {
          "alert_id": "nvram_offline_diff",
          "action": "Review added/removed/modified EFI variables (excluding expected `MTC` counter) against baseline using `virt-fw-vars`."
        },
        {
          "alert_id": "secure_boot_db_key_drift",
          "action": "Audit unauthorized or legacy X.509 certificate in `db`/`KEK`/`PK`, rotate to 2023 CA, remove obsolete certs, and verify PCR[7]."
        },
        {
          "alert_id": "tpm_pcr_changed",
          "action": "Use `tpm2_eventlog` causal event diff to pinpoint the exact boot stage (PCR[0]=FW, PCR[1]=config/boot vars, PCR[4]=boot apps, PCR[7]=Secure Boot policy) before resealing secrets."
        }
      ],
      "fix_hint": "Keep dbx revocation active and deploy modern CA-2023 signed loaders.",
      "fix_keywords": [
        "2023",
        "dbx",
        "verify",
        "keep",
        "clean"
      ]
    }
  ],
  "audit_fixtures": {
    "certs": {
      "kek": {
        "subject": "CN=FWLab Key Exchange Key",
        "sha256": "358e8dae3317a0f1f2c6f5ea16d7a30d00662031135e9564367c75b7113737af"
      },
      "ca_2023": {
        "subject": "CN=FWLab Signature Database Key",
        "sha256": "ec82b49c48c0a5906d609d971b5678d59419e21ea31b8404c5839593ad457f93"
      },
      "ca_2011": {
        "subject": "CN=FWLab Legacy UEFI CA 2011",
        "sha256": "327eda43ef3f659ec494833afeca332bd7def6d1092dfa8dd0ea3a80800b33ca"
      },
      "rogue": {
        "subject": "CN=FWLab Rogue Attacker DB Key",
        "sha256": "ca0d92edbd2e51fde3a6923dc712fecb8df348d47eeaeb443d04999ff5cba550"
      }
    },
    "loaders": {
      "modern_2023": {
        "path": "/EFI/BOOT/BOOTX64.EFI",
        "label": "Modern CA-2023 Loader (FwLabBoot.efi)",
        "auth_sha256": "727c36b38e05df855aa0711c6dcec1fc750972e224e5079621b1aae00818925a",
        "signers": [
          "CN=FWLab Signature Database Key"
        ],
        "signer_fps": [
          "ec82b49c48c0a5906d609d971b5678d59419e21ea31b8404c5839593ad457f93"
        ]
      },
      "legacy_2011": {
        "path": "/EFI/BOOT/BOOTX64.EFI",
        "label": "Legacy CA-2011 Loader (BOOTX64.LEGACY2011.EFI)",
        "auth_sha256": "75cc4e3e2d2067724689a81bf20b419f3c9aef4305dde7b39331fd311e9c94ee",
        "signers": [
          "CN=FWLab Legacy UEFI CA 2011"
        ],
        "signer_fps": [
          "327eda43ef3f659ec494833afeca332bd7def6d1092dfa8dd0ea3a80800b33ca"
        ]
      },
      "unsigned": {
        "path": "/EFI/BOOT/BOOTX64.EFI",
        "label": "Unsigned Loader (FwLabBoot.unsigned.efi)",
        "auth_sha256": "727c36b38e05df855aa0711c6dcec1fc750972e224e5079621b1aae00818925a",
        "signers": [],
        "signer_fps": []
      },
      "rogue_signed": {
        "path": "/EFI/BOOT/BOOTX64.EFI",
        "label": "Loader Signed by Rogue External CA",
        "auth_sha256": "75cc4e3e2d2067724689a81bf20b419f3c9aef4305dde7b39331fd311e9c94ee",
        "signers": [
          "CN=FWLab Rogue Attacker DB Key"
        ],
        "signer_fps": [
          "ca0d92edbd2e51fde3a6923dc712fecb8df348d47eeaeb443d04999ff5cba550"
        ]
      }
    },
    "kernel": {
      "path": "/EFI/FWLAB/VMLINUZ.EFI",
      "label": "Signed Guest Kernel (vmlinuz.signed.efi)",
      "auth_sha256": "6a41042230eca8b2adc3e10eff58b2afae3d04e0bfa1325f9a02b12e4437a474",
      "signers": [
        "CN=FWLab Signature Database Key"
      ],
      "signer_fps": [
        "ec82b49c48c0a5906d609d971b5678d59419e21ea31b8404c5839593ad457f93"
      ]
    }
  }
};
  if (typeof module === 'object' && module.exports) {
    module.exports = DATA;
  }
  if (root) {
    root.FWLabData = DATA;
  }
})(typeof window !== 'undefined' ? window : globalThis);

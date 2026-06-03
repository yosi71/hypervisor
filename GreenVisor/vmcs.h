#pragma once

#include <ntddk.h>

//
// Debug-only trace macro.  In Release builds every HVPRINT expands to nothing,
// keeping hot paths (VM exits, syscall handler) completely free of logging.
//
#ifdef _DEBUG
#  define HVPRINT DbgPrint
#else
#  define HVPRINT(...) ((VOID)0)
#endif

//
// Suppress C4201: nameless struct/union inside PHYSICAL_ADDRESS / LARGE_INTEGER
// and similar WDK types.  This is a valid extension used throughout the WDK.
//
#pragma warning(disable: 4201)

//
// VMCS Field Encodings — Intel SDM Vol. 3C §24.11.2
//
// Encoding layout (16-bit value):
//   Bits 14:13  Width:  0 = 16-bit   1 = 64-bit   2 = 32-bit   3 = natural-width
//   Bits 11:10  Type:   0 = control  1 = read-only 2 = guest    3 = host
//   Bits   9:1  Index
//   Bit      0  Access: 0 = full     1 = high  (64-bit fields only)
//

// ─────────────────────────────────────────────────────────────────────────────
// 16-bit Control Fields  (width=0, type=0)
// ─────────────────────────────────────────────────────────────────────────────
#define VMCS_CTRL_VPID                              0x0000
#define VMCS_CTRL_POSTED_INT_NOTIFY_VECTOR          0x0002
#define VMCS_CTRL_EPTP_INDEX                        0x0004

// ─────────────────────────────────────────────────────────────────────────────
// 16-bit Guest-State Fields  (width=0, type=2)
// ─────────────────────────────────────────────────────────────────────────────
#define VMCS_GUEST_ES_SELECTOR                      0x0800
#define VMCS_GUEST_CS_SELECTOR                      0x0802
#define VMCS_GUEST_SS_SELECTOR                      0x0804
#define VMCS_GUEST_DS_SELECTOR                      0x0806
#define VMCS_GUEST_FS_SELECTOR                      0x0808
#define VMCS_GUEST_GS_SELECTOR                      0x080A
#define VMCS_GUEST_LDTR_SELECTOR                    0x080C
#define VMCS_GUEST_TR_SELECTOR                      0x080E
#define VMCS_GUEST_INTERRUPT_STATUS                 0x0810
#define VMCS_GUEST_PML_INDEX                        0x0812

// ─────────────────────────────────────────────────────────────────────────────
// 16-bit Host-State Fields  (width=0, type=3)
// ─────────────────────────────────────────────────────────────────────────────
#define VMCS_HOST_ES_SELECTOR                       0x0C00
#define VMCS_HOST_CS_SELECTOR                       0x0C02
#define VMCS_HOST_SS_SELECTOR                       0x0C04
#define VMCS_HOST_DS_SELECTOR                       0x0C06
#define VMCS_HOST_FS_SELECTOR                       0x0C08
#define VMCS_HOST_GS_SELECTOR                       0x0C0A
#define VMCS_HOST_TR_SELECTOR                       0x0C0C

// ─────────────────────────────────────────────────────────────────────────────
// 64-bit Control Fields  (width=1, type=0)
// ─────────────────────────────────────────────────────────────────────────────
#define VMCS_CTRL_IO_BITMAP_A                       0x2000
#define VMCS_CTRL_IO_BITMAP_A_HIGH                  0x2001
#define VMCS_CTRL_IO_BITMAP_B                       0x2002
#define VMCS_CTRL_IO_BITMAP_B_HIGH                  0x2003
#define VMCS_CTRL_MSR_BITMAP                        0x2004
#define VMCS_CTRL_MSR_BITMAP_HIGH                   0x2005
#define VMCS_CTRL_VMEXIT_MSR_STORE_ADDR             0x2006
#define VMCS_CTRL_VMEXIT_MSR_STORE_ADDR_HIGH        0x2007
#define VMCS_CTRL_VMEXIT_MSR_LOAD_ADDR              0x2008
#define VMCS_CTRL_VMEXIT_MSR_LOAD_ADDR_HIGH         0x2009
#define VMCS_CTRL_VMENTRY_MSR_LOAD_ADDR             0x200A
#define VMCS_CTRL_VMENTRY_MSR_LOAD_ADDR_HIGH        0x200B
#define VMCS_CTRL_EXECUTIVE_VMCS_PTR                0x200C
#define VMCS_CTRL_EXECUTIVE_VMCS_PTR_HIGH           0x200D
#define VMCS_CTRL_PML_ADDR                          0x200E
#define VMCS_CTRL_PML_ADDR_HIGH                     0x200F
#define VMCS_CTRL_TSC_OFFSET                        0x2010
#define VMCS_CTRL_TSC_OFFSET_HIGH                   0x2011
#define VMCS_CTRL_VIRTUAL_APIC_ADDR                 0x2012
#define VMCS_CTRL_VIRTUAL_APIC_ADDR_HIGH            0x2013
#define VMCS_CTRL_APIC_ACCESS_ADDR                  0x2014
#define VMCS_CTRL_APIC_ACCESS_ADDR_HIGH             0x2015
#define VMCS_CTRL_POSTED_INT_DESC_ADDR              0x2016
#define VMCS_CTRL_POSTED_INT_DESC_ADDR_HIGH         0x2017
#define VMCS_CTRL_VMFUNC_CTRLS                      0x2018
#define VMCS_CTRL_VMFUNC_CTRLS_HIGH                 0x2019
#define VMCS_CTRL_EPTP                              0x201A
#define VMCS_CTRL_EPTP_HIGH                         0x201B
#define VMCS_CTRL_EOI_EXIT_BITMAP_0                 0x201C
#define VMCS_CTRL_EOI_EXIT_BITMAP_0_HIGH            0x201D
#define VMCS_CTRL_EOI_EXIT_BITMAP_1                 0x201E
#define VMCS_CTRL_EOI_EXIT_BITMAP_1_HIGH            0x201F
#define VMCS_CTRL_EOI_EXIT_BITMAP_2                 0x2020
#define VMCS_CTRL_EOI_EXIT_BITMAP_2_HIGH            0x2021
#define VMCS_CTRL_EOI_EXIT_BITMAP_3                 0x2022
#define VMCS_CTRL_EOI_EXIT_BITMAP_3_HIGH            0x2023
#define VMCS_CTRL_EPTP_LIST_ADDR                    0x2024
#define VMCS_CTRL_EPTP_LIST_ADDR_HIGH               0x2025
#define VMCS_CTRL_VMREAD_BITMAP_ADDR                0x2026
#define VMCS_CTRL_VMREAD_BITMAP_ADDR_HIGH           0x2027
#define VMCS_CTRL_VMWRITE_BITMAP_ADDR               0x2028
#define VMCS_CTRL_VMWRITE_BITMAP_ADDR_HIGH          0x2029
#define VMCS_CTRL_VIRT_EXCEPTION_INFO_ADDR          0x202A
#define VMCS_CTRL_VIRT_EXCEPTION_INFO_ADDR_HIGH     0x202B
#define VMCS_CTRL_XSS_EXITING_BITMAP                0x202C
#define VMCS_CTRL_XSS_EXITING_BITMAP_HIGH           0x202D
#define VMCS_CTRL_ENCLS_EXITING_BITMAP              0x202E
#define VMCS_CTRL_ENCLS_EXITING_BITMAP_HIGH         0x202F
#define VMCS_CTRL_TSC_MULTIPLIER                    0x2032
#define VMCS_CTRL_TSC_MULTIPLIER_HIGH               0x2033

// ─────────────────────────────────────────────────────────────────────────────
// 64-bit Read-Only Data Fields  (width=1, type=1)
// ─────────────────────────────────────────────────────────────────────────────
#define VMCS_RO_GUEST_PHYS_ADDR                     0x2400
#define VMCS_RO_GUEST_PHYS_ADDR_HIGH                0x2401

// ─────────────────────────────────────────────────────────────────────────────
// 64-bit Guest-State Fields  (width=1, type=2)
// ─────────────────────────────────────────────────────────────────────────────
#define VMCS_GUEST_VMCS_LINK_PTR                    0x2800
#define VMCS_GUEST_VMCS_LINK_PTR_HIGH               0x2801
#define VMCS_GUEST_DEBUGCTL                         0x2802
#define VMCS_GUEST_DEBUGCTL_HIGH                    0x2803
#define VMCS_GUEST_PAT                              0x2804
#define VMCS_GUEST_PAT_HIGH                         0x2805
#define VMCS_GUEST_EFER                             0x2806
#define VMCS_GUEST_EFER_HIGH                        0x2807
#define VMCS_GUEST_PERF_GLOBAL_CTRL                 0x2808
#define VMCS_GUEST_PERF_GLOBAL_CTRL_HIGH            0x2809
#define VMCS_GUEST_PDPTE0                           0x280A
#define VMCS_GUEST_PDPTE0_HIGH                      0x280B
#define VMCS_GUEST_PDPTE1                           0x280C
#define VMCS_GUEST_PDPTE1_HIGH                      0x280D
#define VMCS_GUEST_PDPTE2                           0x280E
#define VMCS_GUEST_PDPTE2_HIGH                      0x280F
#define VMCS_GUEST_PDPTE3                           0x2810
#define VMCS_GUEST_PDPTE3_HIGH                      0x2811
#define VMCS_GUEST_BNDCFGS                          0x2812
#define VMCS_GUEST_BNDCFGS_HIGH                     0x2813
#define VMCS_GUEST_IA32_XSS                         0x2816
#define VMCS_GUEST_IA32_XSS_HIGH                    0x2817

// ─────────────────────────────────────────────────────────────────────────────
// 64-bit Host-State Fields  (width=1, type=3)
// ─────────────────────────────────────────────────────────────────────────────
#define VMCS_HOST_PAT                               0x2C00
#define VMCS_HOST_PAT_HIGH                          0x2C01
#define VMCS_HOST_EFER                              0x2C02
#define VMCS_HOST_EFER_HIGH                         0x2C03
#define VMCS_HOST_PERF_GLOBAL_CTRL                  0x2C04
#define VMCS_HOST_PERF_GLOBAL_CTRL_HIGH             0x2C05
#define VMCS_HOST_IA32_XSS                          0x2C16
#define VMCS_HOST_IA32_XSS_HIGH                     0x2C17

// ─────────────────────────────────────────────────────────────────────────────
// 32-bit Control Fields  (width=2, type=0)
// ─────────────────────────────────────────────────────────────────────────────
#define VMCS_CTRL_PIN_EXEC                          0x4000
#define VMCS_CTRL_PROC_EXEC                         0x4002
#define VMCS_CTRL_EXCEPTION_BITMAP                  0x4004
#define VMCS_CTRL_PAGE_FAULT_ERR_CODE_MASK          0x4006
#define VMCS_CTRL_PAGE_FAULT_ERR_CODE_MATCH         0x4008
#define VMCS_CTRL_CR3_TARGET_COUNT                  0x400A
#define VMCS_CTRL_VMEXIT_CTRLS                      0x400C
#define VMCS_CTRL_VMEXIT_MSR_STORE_COUNT            0x400E
#define VMCS_CTRL_VMEXIT_MSR_LOAD_COUNT             0x4010
#define VMCS_CTRL_VMENTRY_CTRLS                     0x4012
#define VMCS_CTRL_VMENTRY_MSR_LOAD_COUNT            0x4014
#define VMCS_CTRL_VMENTRY_INT_INFO_FIELD            0x4016
#define VMCS_CTRL_VMENTRY_EXCEPTION_ERR_CODE        0x4018
#define VMCS_CTRL_VMENTRY_INSTR_LEN                 0x401A
#define VMCS_CTRL_TPR_THRESHOLD                     0x401C
#define VMCS_CTRL_PROC_EXEC2                        0x401E
#define VMCS_CTRL_PLE_GAP                           0x4020
#define VMCS_CTRL_PLE_WINDOW                        0x4022

// ─────────────────────────────────────────────────────────────────────────────
// 32-bit Read-Only Data Fields  (width=2, type=1)
// ─────────────────────────────────────────────────────────────────────────────
#define VMCS_RO_VM_INSTR_ERROR                      0x4400
#define VMCS_RO_EXIT_REASON                         0x4402
#define VMCS_RO_VMEXIT_INT_INFO                     0x4404
#define VMCS_RO_VMEXIT_INT_ERR_CODE                 0x4406
#define VMCS_RO_IDT_VECTORING_INT_INFO              0x4408
#define VMCS_RO_IDT_VECTORING_ERR_CODE              0x440A
#define VMCS_RO_VMEXIT_INSTR_LEN                    0x440C
#define VMCS_RO_VMEXIT_INSTR_INFO                   0x440E

// ─────────────────────────────────────────────────────────────────────────────
// 32-bit Guest-State Fields  (width=2, type=2)
// ─────────────────────────────────────────────────────────────────────────────
#define VMCS_GUEST_ES_LIMIT                         0x4800
#define VMCS_GUEST_CS_LIMIT                         0x4802
#define VMCS_GUEST_SS_LIMIT                         0x4804
#define VMCS_GUEST_DS_LIMIT                         0x4806
#define VMCS_GUEST_FS_LIMIT                         0x4808
#define VMCS_GUEST_GS_LIMIT                         0x480A
#define VMCS_GUEST_LDTR_LIMIT                       0x480C
#define VMCS_GUEST_TR_LIMIT                         0x480E
#define VMCS_GUEST_GDTR_LIMIT                       0x4810
#define VMCS_GUEST_IDTR_LIMIT                       0x4812
#define VMCS_GUEST_ES_AR_BYTES                      0x4814
#define VMCS_GUEST_CS_AR_BYTES                      0x4816
#define VMCS_GUEST_SS_AR_BYTES                      0x4818
#define VMCS_GUEST_DS_AR_BYTES                      0x481A
#define VMCS_GUEST_FS_AR_BYTES                      0x481C
#define VMCS_GUEST_GS_AR_BYTES                      0x481E
#define VMCS_GUEST_LDTR_AR_BYTES                    0x4820
#define VMCS_GUEST_TR_AR_BYTES                      0x4822
#define VMCS_GUEST_INTERRUPTIBILITY_STATE           0x4824
#define VMCS_GUEST_ACTIVITY_STATE                   0x4826
#define VMCS_GUEST_SMBASE                           0x4828
#define VMCS_GUEST_SYSENTER_CS                      0x482A
#define VMCS_GUEST_VMX_PREEMPT_TIMER_VALUE          0x482E

// ─────────────────────────────────────────────────────────────────────────────
// 32-bit Host-State Fields  (width=2, type=3)
// ─────────────────────────────────────────────────────────────────────────────
#define VMCS_HOST_SYSENTER_CS                       0x4C00

// ─────────────────────────────────────────────────────────────────────────────
// Natural-Width Control Fields  (width=3, type=0)
// ─────────────────────────────────────────────────────────────────────────────
#define VMCS_CTRL_CR0_GUEST_HOST_MASK               0x6000
#define VMCS_CTRL_CR4_GUEST_HOST_MASK               0x6002
#define VMCS_CTRL_CR0_READ_SHADOW                   0x6004
#define VMCS_CTRL_CR4_READ_SHADOW                   0x6006
#define VMCS_CTRL_CR3_TARGET_0                      0x6008
#define VMCS_CTRL_CR3_TARGET_1                      0x600A
#define VMCS_CTRL_CR3_TARGET_2                      0x600C
#define VMCS_CTRL_CR3_TARGET_3                      0x600E

// ─────────────────────────────────────────────────────────────────────────────
// Natural-Width Read-Only Data Fields  (width=3, type=1)
// ─────────────────────────────────────────────────────────────────────────────
#define VMCS_RO_EXIT_QUALIFICATION                  0x6400
#define VMCS_RO_IO_RCX                              0x6402
#define VMCS_RO_IO_RSI                              0x6404
#define VMCS_RO_IO_RDI                              0x6406
#define VMCS_RO_IO_RIP                              0x6408
#define VMCS_RO_GUEST_LINEAR_ADDR                   0x640A

// ─────────────────────────────────────────────────────────────────────────────
// Natural-Width Guest-State Fields  (width=3, type=2)
// ─────────────────────────────────────────────────────────────────────────────
#define VMCS_GUEST_CR0                              0x6800
#define VMCS_GUEST_CR3                              0x6802
#define VMCS_GUEST_CR4                              0x6804
#define VMCS_GUEST_ES_BASE                          0x6806
#define VMCS_GUEST_CS_BASE                          0x6808
#define VMCS_GUEST_SS_BASE                          0x680A
#define VMCS_GUEST_DS_BASE                          0x680C
#define VMCS_GUEST_FS_BASE                          0x680E
#define VMCS_GUEST_GS_BASE                          0x6810
#define VMCS_GUEST_LDTR_BASE                        0x6812
#define VMCS_GUEST_TR_BASE                          0x6814
#define VMCS_GUEST_GDTR_BASE                        0x6816
#define VMCS_GUEST_IDTR_BASE                        0x6818
#define VMCS_GUEST_DR7                              0x681A
#define VMCS_GUEST_RSP                              0x681C
#define VMCS_GUEST_RIP                              0x681E
#define VMCS_GUEST_RFLAGS                           0x6820
#define VMCS_GUEST_PENDING_DBG_EXCEPTIONS           0x6822
#define VMCS_GUEST_SYSENTER_ESP                     0x6824
#define VMCS_GUEST_SYSENTER_EIP                     0x6826

// ─────────────────────────────────────────────────────────────────────────────
// Natural-Width Host-State Fields  (width=3, type=3)
// ─────────────────────────────────────────────────────────────────────────────
#define VMCS_HOST_CR0                               0x6C00
#define VMCS_HOST_CR3                               0x6C02
#define VMCS_HOST_CR4                               0x6C04
#define VMCS_HOST_FS_BASE                           0x6C06
#define VMCS_HOST_GS_BASE                           0x6C08
#define VMCS_HOST_TR_BASE                           0x6C0A
#define VMCS_HOST_GDTR_BASE                         0x6C0C
#define VMCS_HOST_IDTR_BASE                         0x6C0E
#define VMCS_HOST_SYSENTER_ESP                      0x6C10
#define VMCS_HOST_SYSENTER_EIP                      0x6C12
#define VMCS_HOST_RSP                               0x6C14
#define VMCS_HOST_RIP                               0x6C16

// =============================================================================
// VMX Capability MSR Addresses — Intel SDM Vol. 3C Appendix A
// =============================================================================
#define IA32_VMX_PINBASED_CTLS_MSR                  0x481
#define IA32_VMX_PROCBASED_CTLS_MSR                 0x482
#define IA32_VMX_EXIT_CTLS_MSR                      0x483
#define IA32_VMX_ENTRY_CTLS_MSR                     0x484
#define IA32_VMX_MISC_MSR                           0x485
#define IA32_VMX_CR0_FIXED0_MSR                     0x486
#define IA32_VMX_CR0_FIXED1_MSR                     0x487
#define IA32_VMX_CR4_FIXED0_MSR                     0x488
#define IA32_VMX_CR4_FIXED1_MSR                     0x489
#define IA32_VMX_PROCBASED_CTLS2_MSR                0x48B
#define IA32_VMX_EPT_VPID_CAP_MSR                   0x48C
#define IA32_VMX_TRUE_PINBASED_CTLS_MSR             0x48D
#define IA32_VMX_TRUE_PROCBASED_CTLS_MSR            0x48E
#define IA32_VMX_TRUE_EXIT_CTLS_MSR                 0x48F
#define IA32_VMX_TRUE_ENTRY_CTLS_MSR                0x490

// =============================================================================
// Miscellaneous MSR Addresses used during VMCS initialization
// =============================================================================
#define IA32_DEBUGCTL_MSR                           0x1D9
#define IA32_PAT_MSR                                0x277
#define IA32_EFER_MSR                               0xC0000080
#define IA32_FS_BASE_MSR                            0xC0000100
#define IA32_GS_BASE_MSR                            0xC0000101
#define IA32_KERNEL_GS_BASE_MSR                     0xC0000102
#define IA32_SYSENTER_CS_MSR                        0x174
#define IA32_SYSENTER_ESP_MSR                       0x175
#define IA32_SYSENTER_EIP_MSR                       0x176
#define IA32_XSS_MSR                                0xDA0

// =============================================================================
// Control Field Bit Definitions — Intel SDM Vol. 3C §24.6 / §24.7 / §24.8
//
// NOTE: CPUID does NOT have a control bit. Per SDM §25.1.2, CPUID always
// causes a VM exit unconditionally in VMX non-root operation, regardless of
// any execution-control field.
// =============================================================================

// ─── Pin-Based VM-Execution Controls  (VMCS_CTRL_PIN_EXEC) ───────────────────
// SDM Vol. 3C Table 24-5
#define PIN_CTRL_EXT_INT_EXITING                    (1UL <<  0)
#define PIN_CTRL_NMI_EXITING                        (1UL <<  3)
#define PIN_CTRL_VIRTUAL_NMIS                       (1UL <<  5)
#define PIN_CTRL_VMX_PREEMPTION_TIMER               (1UL <<  6)
#define PIN_CTRL_PROCESS_POSTED_INTS                (1UL <<  7)

// ─── Primary Processor-Based VM-Execution Controls  (VMCS_CTRL_PROC_EXEC) ────
// SDM Vol. 3C Table 24-6
#define PROC_CTRL_INT_WINDOW_EXITING                (1UL <<  2)
#define PROC_CTRL_USE_TSC_OFFSETTING                (1UL <<  3)
#define PROC_CTRL_HLT_EXITING                       (1UL <<  7)
#define PROC_CTRL_INVLPG_EXITING                    (1UL <<  9)
#define PROC_CTRL_MWAIT_EXITING                     (1UL << 10)
#define PROC_CTRL_RDPMC_EXITING                     (1UL << 11)
#define PROC_CTRL_RDTSC_EXITING                     (1UL << 12)
#define PROC_CTRL_CR3_LOAD_EXITING                  (1UL << 15)
#define PROC_CTRL_CR3_STORE_EXITING                 (1UL << 16)
#define PROC_CTRL_CR8_LOAD_EXITING                  (1UL << 19)
#define PROC_CTRL_CR8_STORE_EXITING                 (1UL << 20)
#define PROC_CTRL_USE_TPR_SHADOW                    (1UL << 21)
#define PROC_CTRL_NMI_WINDOW_EXITING                (1UL << 22)
#define PROC_CTRL_MOV_DR_EXITING                    (1UL << 23)
#define PROC_CTRL_UNCOND_IO_EXITING                 (1UL << 24)
#define PROC_CTRL_USE_IO_BITMAPS                    (1UL << 25)
#define PROC_CTRL_MONITOR_TRAP_FLAG                 (1UL << 27)
#define PROC_CTRL_USE_MSR_BITMAPS                   (1UL << 28)
#define PROC_CTRL_MONITOR_EXITING                   (1UL << 29)
#define PROC_CTRL_PAUSE_EXITING                     (1UL << 30)
#define PROC_CTRL_ACTIVATE_SECONDARY_CTRLS          (1UL << 31)

// ─── Secondary Processor-Based VM-Execution Controls  (VMCS_CTRL_PROC_EXEC2) ─
// SDM Vol. 3C Table 24-7  (requires PROC_CTRL_ACTIVATE_SECONDARY_CTRLS)
#define PROC_CTRL2_VIRTUALIZE_APIC_ACCESSES         (1UL <<  0)
#define PROC_CTRL2_ENABLE_EPT                       (1UL <<  1)
#define PROC_CTRL2_DESCRIPTOR_TABLE_EXITING         (1UL <<  2)
#define PROC_CTRL2_ENABLE_RDTSCP                    (1UL <<  3)
#define PROC_CTRL2_VIRTUALIZE_X2APIC_MODE           (1UL <<  4)
#define PROC_CTRL2_ENABLE_VPID                      (1UL <<  5)
#define PROC_CTRL2_WBINVD_EXITING                   (1UL <<  6)
#define PROC_CTRL2_UNRESTRICTED_GUEST               (1UL <<  7)
#define PROC_CTRL2_APIC_REGISTER_VIRTUALIZATION     (1UL <<  8)
#define PROC_CTRL2_VIRTUAL_INT_DELIVERY             (1UL <<  9)
#define PROC_CTRL2_PAUSE_LOOP_EXITING               (1UL << 10)
#define PROC_CTRL2_RDRAND_EXITING                   (1UL << 11)
#define PROC_CTRL2_ENABLE_INVPCID                   (1UL << 12)
#define PROC_CTRL2_ENABLE_VM_FUNCTIONS              (1UL << 13)
#define PROC_CTRL2_VMCS_SHADOWING                   (1UL << 14)
#define PROC_CTRL2_ENABLE_ENCLS_EXITING             (1UL << 15)
#define PROC_CTRL2_RDSEED_EXITING                   (1UL << 16)
#define PROC_CTRL2_ENABLE_PML                       (1UL << 17)
#define PROC_CTRL2_EPT_VIOLATION_VE                 (1UL << 18)
#define PROC_CTRL2_CONCEAL_VMX_FROM_PT              (1UL << 19)
#define PROC_CTRL2_ENABLE_XSAVES_XRSTORS            (1UL << 20)
#define PROC_CTRL2_MODE_BASED_EXEC_CTRL_EPT         (1UL << 22)
#define PROC_CTRL2_USE_TSC_SCALING                  (1UL << 25)

// ─── VM-Exit Controls  (VMCS_CTRL_VMEXIT_CTRLS) ──────────────────────────────
// SDM Vol. 3C Table 24-13
#define VMEXIT_CTRL_SAVE_DEBUG_CTRLS                (1UL <<  2)
#define VMEXIT_CTRL_HOST_ADDR_SPACE_SIZE            (1UL <<  9)
#define VMEXIT_CTRL_LOAD_IA32_PERF_GLOBAL_CTRL      (1UL << 12)
#define VMEXIT_CTRL_ACK_INT_ON_EXIT                 (1UL << 15)
#define VMEXIT_CTRL_SAVE_IA32_PAT                   (1UL << 18)
#define VMEXIT_CTRL_LOAD_IA32_PAT                   (1UL << 19)
#define VMEXIT_CTRL_SAVE_IA32_EFER                  (1UL << 20)
#define VMEXIT_CTRL_LOAD_IA32_EFER                  (1UL << 21)
#define VMEXIT_CTRL_SAVE_VMX_PREEMPT_TIMER          (1UL << 22)

// ─── VM-Entry Controls  (VMCS_CTRL_VMENTRY_CTRLS) ────────────────────────────
// SDM Vol. 3C Table 24-15
#define VMENTRY_CTRL_LOAD_DEBUG_CTRLS               (1UL <<  2)
#define VMENTRY_CTRL_IA32E_MODE_GUEST               (1UL <<  9)
#define VMENTRY_CTRL_ENTRY_TO_SMM                   (1UL << 10)
#define VMENTRY_CTRL_DEACTIVATE_DUAL_MONITOR        (1UL << 11)
#define VMENTRY_CTRL_LOAD_IA32_PERF_GLOBAL_CTRL     (1UL << 13)
#define VMENTRY_CTRL_LOAD_IA32_PAT                  (1UL << 14)
#define VMENTRY_CTRL_LOAD_IA32_EFER                 (1UL << 15)
#define VMENTRY_CTRL_LOAD_IA32_BNDCFGS              (1UL << 16)
#define VMENTRY_CTRL_CONCEAL_VMX_FROM_PT            (1UL << 17)

// ─── Segment Access-Rights (AR) byte format  (SDM Vol. 3C §24.4.1) ───────────
// Used when writing VMCS_GUEST_xS_AR_BYTES fields.
#define VMX_SEGMENT_AR_UNUSABLE                     (1UL << 16)
#define VMX_SEGMENT_AR_TYPE_SHIFT                   0
#define VMX_SEGMENT_AR_S_BIT                        (1UL <<  4)
#define VMX_SEGMENT_AR_P_BIT                        (1UL <<  7)
#define VMX_SEGMENT_AR_L_BIT                        (1UL << 13)
#define VMX_SEGMENT_AR_DB_BIT                       (1UL << 14)
#define VMX_SEGMENT_AR_G_BIT                        (1UL << 15)

// =============================================================================
// VMCS Helper Function Declarations  (vmcs.cpp — non-paged)
// =============================================================================

ULONG
AdjustControlMsr(
    _In_ ULONG Msr,
    _In_ ULONG RequestedValue);

PUINT64
GetSegmentDescriptor(
    _In_ PUINT64 GdtBase,
    _In_ USHORT  Selector);

ULONG
GetSegmentAccessRights(
    _In_ USHORT Selector);

NTSTATUS
InitializeVmcsControls(VOID);

NTSTATUS
InitializeVmcsState(_In_ PVMX_PER_PROCESSOR_STATE State);

// =============================================================================
// VM-Exit Guest Context
// =============================================================================

//
// Snapshot of all guest general-purpose registers saved by AsmVmExitHandler
// on the host stack at every VM exit.
//
// Layout MUST match the push sequence in exit_handler.asm:
//   push R15 (highest addr) ... push RAX (lowest addr = new RSP = struct base)
//
// Total size: 15 × 8 = 120 (0x78) bytes.
//
// FPU / XMM state is NOT stored here.  It is saved to and restored from a
// separate, per-CPU PAGE_SIZE buffer (g_FxSaveAreaTable[cpu]) that is
// allocated at driver init.  PAGE_SIZE alignment guarantees the 16-byte
// alignment required by FXSAVE / FXRSTOR without any stack-arithmetic tricks.
//
typedef struct _GUEST_CONTEXT
{
    ULONG64 Rax;    // [RSP + 0x00]
    ULONG64 Rbx;    // [RSP + 0x08]
    ULONG64 Rcx;    // [RSP + 0x10]
    ULONG64 Rdx;    // [RSP + 0x18]
    ULONG64 Rsi;    // [RSP + 0x20]
    ULONG64 Rdi;    // [RSP + 0x28]
    ULONG64 Rbp;    // [RSP + 0x30]
    ULONG64 R8;     // [RSP + 0x38]
    ULONG64 R9;     // [RSP + 0x40]
    ULONG64 R10;    // [RSP + 0x48]
    ULONG64 R11;    // [RSP + 0x50]
    ULONG64 R12;    // [RSP + 0x58]
    ULONG64 R13;    // [RSP + 0x60]
    ULONG64 R14;    // [RSP + 0x68]
    ULONG64 R15;    // [RSP + 0x70]
} GUEST_CONTEXT, *PGUEST_CONTEXT;

// =============================================================================
// Assembly Entry Points  (exit_handler.asm)
// =============================================================================

#ifdef __cplusplus
extern "C" {
#endif

VOID AsmVmExitHandler(VOID);

VOID VmExitDispatcher(PGUEST_CONTEXT Context);

#ifdef __cplusplus
}
#endif

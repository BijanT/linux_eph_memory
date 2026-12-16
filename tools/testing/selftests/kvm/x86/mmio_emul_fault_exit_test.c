// SPDX-License-Identifier: GPL-2.0
/*
 * Test for KVM_CAP_X86_MMIO_EMUL_FAULT_EXIT.
 */
#include "flds_emulation.h"
#include "processor.h"
#include "test_util.h"
#include "ucall_common.h"

#define MMIO_GPA	0x700000000
#define MMIO_GVA	MMIO_GPA
/* Use an offset to check that the exact address is reported. */
#define MMIO_OFFSET	0x128
#define MMIO_SLOT	10

static void guest_code(void)
{
	u8 vector;

	/* Enabled, no memslot: userspace adds a memslot and retries. */
	flds(MMIO_GVA + MMIO_OFFSET);
	GUEST_SYNC(1);

	/* Disabled, no memslot: KVM injects a #UD. */
	vector = kvm_asm_safe(FLDS_MEM_EAX, "a"(MMIO_GVA + MMIO_OFFSET));
	GUEST_ASSERT_EQ(vector, UD_VECTOR);
	GUEST_DONE();
}

int main(int argc, char *argv[])
{
	struct kvm_regs before, after;
	struct kvm_vcpu *vcpu;
	struct kvm_run *run;
	struct kvm_vm *vm;
	struct ucall uc;
	int r;

	TEST_REQUIRE(kvm_has_cap(KVM_CAP_X86_MMIO_EMUL_FAULT_EXIT));
	TEST_REQUIRE(kvm_is_tdp_enabled());

	vm = vm_create_with_one_vcpu(&vcpu, guest_code);
	run = vcpu->run;
	vm_enable_cap(vm, KVM_CAP_X86_MMIO_EMUL_FAULT_EXIT, 1);
	virt_map(vm, MMIO_GVA, MMIO_GPA, 1);

	/* Retrying without resolving the fault must not make progress. */
	for (int i = 0; i < 2; i++) {
		r = _vcpu_run(vcpu);
		TEST_ASSERT(r == -1 && errno == EFAULT,
			    "Expected EFAULT, got r = %d, errno = %d", r, errno);
		TEST_ASSERT_KVM_EXIT_REASON(vcpu, KVM_EXIT_MEMORY_FAULT);
		TEST_ASSERT_EQ(run->memory_fault.flags,
			       KVM_MEMORY_EXIT_FLAG_EMUL_FAILURE);
		TEST_ASSERT_EQ(run->memory_fault.gpa, MMIO_GPA + MMIO_OFFSET);
		TEST_ASSERT_EQ(run->memory_fault.size, 1);

		vcpu_regs_get(vcpu, i ? &after : &before);
	}
	TEST_ASSERT_EQ(before.rip, after.rip);

	vm_userspace_mem_region_add(vm, VM_MEM_SRC_ANONYMOUS, MMIO_GPA,
				    MMIO_SLOT, 1, 0);
	vcpu_run(vcpu);
	TEST_ASSERT_EQ(get_ucall(vcpu, &uc), UCALL_SYNC);

	vm_mem_region_delete(vm, MMIO_SLOT);
	vm_enable_cap(vm, KVM_CAP_X86_MMIO_EMUL_FAULT_EXIT, 0);

	/*
	 * KVM also exits when it injects the #UD, because the guest is at CPL0.
	 * Run the vCPU again to deliver the #UD.
	 */
	vcpu_run(vcpu);
	TEST_ASSERT_KVM_EXIT_REASON(vcpu, KVM_EXIT_INTERNAL_ERROR);
	TEST_ASSERT_EQ(run->internal.suberror, KVM_INTERNAL_ERROR_EMULATION);
	vcpu_run(vcpu);

	if (get_ucall(vcpu, &uc) == UCALL_ABORT)
		REPORT_GUEST_ASSERT(uc);
	TEST_ASSERT_EQ(uc.cmd, UCALL_DONE);

	kvm_vm_free(vm);
	return 0;
}

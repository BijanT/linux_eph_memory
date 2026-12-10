#include <linux/kernel.h>
#include <linux/bitmap.h>
#include <linux/blkdev.h>
#include <linux/dax.h>
#include <linux/falloc.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/fs_parser.h>
#include <linux/iomap.h>
#include <linux/kobject.h>
#include <linux/maple_tree.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/namei.h>
#include <linux/pagemap.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/seq_file.h>
#include <linux/sort.h>
#include <linux/spinlock.h>
#include <linux/statfs.h>
#include <linux/string_choices.h>
#include <linux/types.h>
#include <linux/vmalloc.h>
#include <asm/asm.h>

#include "ephmfs.h"
#include "ephmfs_uapi.h"

static const struct super_operations ephmfs_ops;
static const struct inode_operations ephmfs_dir_inode_ops;
static struct vm_operations_struct ephmfs_vm_ops;
static struct kobj_attribute ephmfs_devs_attr;
static struct kobj_attribute ephmfs_remove_attr;
static struct kobj_attribute ephmfs_revoke_attr;

struct ephmfs_dev_rank {
	struct ephmfs_dev_info *dev_info;
	bool uses_dev; /* Does the inode already use the device? */
	u64 nr_files; /* The number of files using the device */
	u64 list_pos; /* Position in sbi->dax_devs as tie breaker */
};

static int ephmfs_dev_rank_cmp(const void *a, const void *b)
{
	const struct ephmfs_dev_rank *rank_a = a;
	const struct ephmfs_dev_rank *rank_b = b;

	/* Prefer devices that the inode already uses */
	if (rank_a->uses_dev != rank_b->uses_dev)
		return rank_a->uses_dev ? -1 : 1;

	/* Prefer devices with fewer files using them */
	if (rank_a->nr_files != rank_b->nr_files)
		return cmp_int(rank_a->nr_files, rank_b->nr_files);

	/* Tie breaker: prefer devices earlier in the list */
	return cmp_int(rank_a->list_pos, rank_b->list_pos);
}

static struct ephmfs_sb_info *EMFS_SB(struct super_block *sb)
{
	return sb->s_fs_info;
}

static struct ephmfs_inode_info *EMFS_INODE(struct inode *inode)
{
	return inode->i_private;
}

/*
 * Zero size bytes of memory starting at addr (should be page-aligned, but I
 * guess doesn't have to).
 * Returns non-zero if the memory was not successfully zeroed.
 */
static inline int ephmfs_clear_page(void *addr, u64 size)
{
	/*
	 * Since we are clearing ephemeral memory that can be revoked at any
	 * time, we can't just use memset. Instead, we use rep stosb, and
	 * add that instruction to the exception table, so if an MCE occurs,
	 * we will recover, and the revoked variable will never be cleared.
	 * We also need to add the instruction after rep stosb to the exception
	 * table due to a quirk with QEMU. If the page becomes revoked for only
	 * the last store, QEMU will issue the MMIO write, then consider the
	 * instruction finished before checking if the write succeeded. This
	 * makes it appear like the following instruction triggered the MCE.
	 * See https://gcc.gnu.org/onlinedocs/gcc/Machine-Constraints.html for
	 * information on the ASM constraints.
	 * High level: "c" is register C, "D" is the di register, and "a" is
	 * register A.
	 */
	int revoked = 1;
	asm volatile(
		"1: rep stosb\n"
		"2: xor %[revoked], %[revoked]\n"
		"3:\n"
		_ASM_EXTABLE_TYPE(1b, 3b, EX_TYPE_DEFAULT_MCE_SAFE)
		_ASM_EXTABLE_TYPE(2b, 3b, EX_TYPE_DEFAULT_MCE_SAFE)
		: [revoked] "+r" (revoked), "+c" (size), "+D" (addr)
		: "a" (0)
		: "memory"
	);

	return revoked;
}

/*
 * Serializes ephmfs_notify_failure() against the release of a DAX holder.
 * The DAX core does not wait for running holder callbacks when the holder is
 * released, and the callback finds its dev_info through the holder pointer.
 * Callbacks hold this for read for their whole duration. Releasing a holder
 * clears the pointer and then takes this for write, which waits for callbacks
 * that already started. Callbacks that start later see no holder.
 */
static DECLARE_RWSEM(ephmfs_notify_sem);

/*
 * Release the DAX holder for a device. Safe to call more than once.
 * Must be able to sleep.
 */
static void ephmfs_release_dax_holder(struct ephmfs_dev_info *dev_info)
{
	bool released;

	spin_lock(&dev_info->lock);
	released = dev_info->holder_released;
	dev_info->holder_released = true;
	spin_unlock(&dev_info->lock);

	if (!released)
		fs_put_dax(dev_info->dax_dev, dev_info);
}

/*
 * Wait for any running ephmfs_notify_failure() callbacks to finish.
 */
static void ephmfs_notify_barrier(void)
{
	down_write(&ephmfs_notify_sem);
	up_write(&ephmfs_notify_sem);
}

/*
 * Remove a device from the superblock and free its resources.
 * Should only be called if the device is not in use.
 */
static void remove_dev_info(struct ephmfs_dev_info *dev_info)
{
	struct ephmfs_sb_info *sbi = dev_info->sbi;

	down_write(&sbi->lock);
	list_del(&dev_info->node);
	sbi->num_devs--;
	up_write(&sbi->lock);

	ephmfs_release_dax_holder(dev_info);
	/*
	 * Make sure any call to ephmfs_notify_failure() with the holder of
	 * dev_info has finished, so the callback doesn't access freed memory.
	 */
	ephmfs_notify_barrier();
	kfree(dev_info->dev_name);
	vfree(dev_info->pages);
	bitmap_free(dev_info->unmapped_chunks);
	kfree(dev_info);
}

static void ephmfs_remove_dev_info_work_fn(struct work_struct *work)
{
	struct ephmfs_dev_info *dev_info =
		container_of(work, struct ephmfs_dev_info, remove_work);

	remove_dev_info(dev_info);
}

/*
 * Try to remove a device if it is safe to do so.
 * If all_revoked is false, the device is removed if no pages are in use.
 * If it is true, the device is only removed if no pages are in use and all
 * pages are revoked.
 */
static bool ephmfs_dev_info_try_remove_locked(struct ephmfs_dev_info *dev_info, bool all_revoked)
{
	struct ephmfs_sb_info *sbi = dev_info->sbi;
	bool removable;

	removable = !dev_info->removed && dev_info->in_use_pages == 0;
	if (all_revoked)
		removable = removable && dev_info->revoked_pages == dev_info->num_pages;
	if (removable) {
		dev_info->removed = true;
		/*
		 * ephmfs_remove_dev_info_work_fn takes the dev_info lock via
		 * ephmfs_release_dax_holder before freeing dev_info, so there
		 * cannot be a use-after-free with the following unlock.
		 */
		queue_work(sbi->wq, &dev_info->remove_work);
	}
	return removable;
}

static bool ephmfs_dev_info_try_remove(struct ephmfs_dev_info *dev_info, bool all_revoked)
{
	bool removable;

	spin_lock(&dev_info->lock);
	removable = ephmfs_dev_info_try_remove_locked(dev_info, all_revoked);
	spin_unlock(&dev_info->lock);
	return removable;
}

/* Call holding ephmfs_dev_info.lock */
static void ephmfs_revoke_single_page(struct ephmfs_page *page)
{
	struct ephmfs_dev_info *dev_info = page->dev_info;
	spin_lock(&page->lock);

	/*
	 * Should be handled by the check in ephmfs_revoke_page, but check
	 * again just in case.
	 */
	if (unlikely(page->revoked))
		goto unlock;

	list_del(&page->node);
	WRITE_ONCE(page->revoked, true);
	dev_info->revoked_pages++;
	if (page->on_free_list) {
		dev_info->free_pages--;
		page->on_free_list = false;
	}

unlock:
	spin_unlock(&page->lock);
}

static void ephmfs_revoke_page(struct ephmfs_page *page, bool dev_info_held)
{
	struct ephmfs_dev_info *dev_info = page->dev_info;
	struct ephmfs_page *p;
	u64 chunk_page_size;
	u64 start;
	u64 end;

	/*
	 * If this page is already revoked, it's chunk should be revoked too,
	 * so we can just return.
	 */
	if (READ_ONCE(page->revoked))
		return;

	/*
	 * ephmfs_dev_info.sbi and ephmfs_page.page_num are constant, so no
	 * lock required.
	 */
	chunk_page_size = EPHMFS_CHUNK_SIZE / dev_info->sbi->page_size;
	start = page->page_num & ~(chunk_page_size - 1);
	end = min(start + chunk_page_size, dev_info->num_pages);

	if (!dev_info_held)
		spin_lock(&dev_info->lock);

	/*
	 * When one page is revoked, all pages in the same contiguous
	 * EPHMFS_CHUNK_SIZE chunk are also revoked.
	 */
	for (u64 page_num = start; page_num < end; page_num++) {
		p = &dev_info->pages[page_num];

		ephmfs_revoke_single_page(p);
	}

	if (!dev_info_held)
		spin_unlock(&dev_info->lock);
}

/*
 * Try to allocate a page from dev_info. Returns NULL if the device is
 * removed or has no usable free pages. Takes and releases dev_info->lock.
 */
static struct ephmfs_page*
ephmfs_alloc_page_from_dev(struct ephmfs_dev_info *dev_info)
{
	u64 page_size = dev_info->sbi->page_size;
	u64 page_shift = ilog2(page_size);
	struct ephmfs_page *page;
	void *kaddr;

	spin_lock(&dev_info->lock);
	if (dev_info->free_pages == 0 || dev_info->removed)
		goto unlock;

	page = list_first_entry(&dev_info->free_list, struct ephmfs_page, node);
	while (!list_entry_is_head(page, &dev_info->free_list, node)) {
		list_del(&page->node);
		list_add_tail(&page->node, &dev_info->active_list);
		dev_info->in_use_pages++;
		page->on_free_list = false;
		dev_info->free_pages--;

		/*
		 * Attempt to clear the page. Release the dev_info lock
		 * since clearing is expensive.
		 */
		spin_unlock(&dev_info->lock);
		kaddr = dev_info->kaddr + (page->page_num << page_shift);
		if (!ephmfs_clear_page(kaddr, page_size)) {
			/* dev_info lock is already unlocked */
			return page;
		}

		/* The page is bad, revoke it and try the next one */
		spin_lock(&dev_info->lock);
		ephmfs_revoke_page(page, true);
		dev_info->in_use_pages--;
		ephmfs_dev_info_try_remove_locked(dev_info, true);

		page = list_first_entry(&dev_info->free_list,
			struct ephmfs_page, node);
	}
unlock:
	spin_unlock(&dev_info->lock);
	return NULL;
}

/*
 * Returns an array of the devices in sbi->dax_devs, most preferred first, or
 * NULL if the array could not be allocated.
 * Must be called with sbi->lock held, and sbi->lock must be held as long as
 * the returned array is used.
 * The returned array has a size of sbi->num_devs and the caller is responsible
 * for freeing it.
 */
static struct ephmfs_dev_rank*
ephmfs_get_alloc_order(struct ephmfs_sb_info *sbi,
		       struct ephmfs_inode_info *inode_info)
{
	struct ephmfs_dev_info *dev_info;
	struct ephmfs_inode_dev *inode_dev;
	struct ephmfs_dev_rank *dev_ranks;
	u64 i = 0;

	dev_ranks = kcalloc(sbi->num_devs, sizeof(*dev_ranks),
			    GFP_KERNEL | __GFP_NOWARN);
	if (!dev_ranks)
		return NULL;

	spin_lock(&inode_info->lock);
	list_for_each_entry(dev_info, &sbi->dax_devs, node) {
		spin_lock(&dev_info->lock);
		dev_ranks[i].dev_info = dev_info;
		dev_ranks[i].nr_files = dev_info->nr_files;
		dev_ranks[i].list_pos = i;
		spin_unlock(&dev_info->lock);

		list_for_each_entry(inode_dev, &inode_info->dev_list, node) {
			if (inode_dev->dev_info == dev_info) {
				dev_ranks[i].uses_dev = true;
				break;
			}
		}
		i++;
	}
	spin_unlock(&inode_info->lock);

	sort(dev_ranks, sbi->num_devs, sizeof(*dev_ranks),
	     ephmfs_dev_rank_cmp, NULL);
	return dev_ranks;
}

static struct ephmfs_page *ephmfs_alloc_page(struct ephmfs_sb_info *sbi,
					     struct ephmfs_inode_info *inode_info)
{
	struct ephmfs_page *page = NULL;
	struct ephmfs_dev_info *dev_info;
	struct ephmfs_dev_rank *dev_ranks;

	down_read(&sbi->lock);
	dev_ranks = ephmfs_get_alloc_order(sbi, inode_info);
	if (dev_ranks) {
		for (u64 i = 0; i < sbi->num_devs && !page; i++)
			page = ephmfs_alloc_page_from_dev(dev_ranks[i].dev_info);
	} else {
		/* Could not rank the devices; fall back to list order */
		list_for_each_entry(dev_info, &sbi->dax_devs, node) {
			page = ephmfs_alloc_page_from_dev(dev_info);
			if (page)
				break;
		}
	}
	up_read(&sbi->lock);
	kfree(dev_ranks);
	return page;
}

static void ephmfs_free_page(struct ephmfs_page *page, bool dec_nr_files)
{
	struct ephmfs_dev_info *dev_info = page->dev_info;

	spin_lock(&dev_info->lock);
	spin_lock(&page->lock);

	if (dec_nr_files)
		dev_info->nr_files--;
	if (WARN_ON(dev_info->in_use_pages == 0))
		goto unlock;
	dev_info->in_use_pages--;
	page->page_offset = 0;
	page->inode = NULL;
	if (page->revoked)
		goto unlock;

	list_del(&page->node);
	list_add(&page->node, &dev_info->free_list);
	dev_info->free_pages++;
	page->on_free_list = true;

unlock:
	if (dev_info->in_use_pages == 0)
		ephmfs_dev_info_try_remove_locked(dev_info, true);
	spin_unlock(&page->lock);
	spin_unlock(&dev_info->lock);
}

/* Called with inode_info->lock held */
static void ephmfs_inode_release_page(struct ephmfs_inode_info *inode_info,
				      struct ephmfs_page *page)
{
	struct ephmfs_inode_dev *inode_dev;
	struct ephmfs_dev_info *dev_info = page->dev_info;
	bool dec_nr_files = false;
	bool found = false;

	/* Find the device in the file's list of devices */
	list_for_each_entry(inode_dev, &inode_info->dev_list, node) {
		if (inode_dev->dev_info == dev_info) {
			found = true;
			if (WARN_ON(inode_dev->num_pages == 0))
				break;
			inode_dev->num_pages--;
			if (inode_dev->num_pages == 0) {
				list_del(&inode_dev->node);
				dec_nr_files = true;
				kfree(inode_dev);
			}
			break;
		}
	}

	WARN_ONCE(!found,
		  "ephmfs_inode_release_page: page %llu not found in inode %lu's device list",
		  page->page_num, inode_info->inode->i_ino);
	ephmfs_free_page(page, dec_nr_files);
}

/*
 * Update the accounting for a page being added to a file.
 * Must be called with the inode_info lock held.
 */
static void ephmfs_inode_add_page(struct ephmfs_inode_info *inode_info,
				  struct ephmfs_page *page,
				  struct ephmfs_inode_dev *new_inode_dev)
{
	struct ephmfs_inode_dev *inode_dev;
	struct ephmfs_dev_info *dev_info = page->dev_info;

	/* Find the device in the file's list of devices */
	list_for_each_entry(inode_dev, &inode_info->dev_list, node) {
		if (inode_dev->dev_info == dev_info) {
			inode_dev->num_pages++;
			kfree(new_inode_dev);
			return;
		}
	}

	new_inode_dev->dev_info = dev_info;
	new_inode_dev->num_pages = 1;
	spin_lock(&dev_info->lock);
	dev_info->nr_files++;
	spin_unlock(&dev_info->lock);
	list_add(&new_inode_dev->node, &inode_info->dev_list);
}

/*
 * Allocate a page and insert it into the inode's maple tree at the given
 * offset, if a page does not already exist at that offset.
 * Returns either the existing page, the newly allocated page, or an
 * ERR_PTR(-errno) on failure.
 * If new is non NULL, *new will be set to true if a new page was allocated.
 * Takes ephmfs_inode_info.lock internally.
 */
static struct ephmfs_page *ephmfs_alloc_and_insert_page(struct ephmfs_sb_info *sbi,
	struct ephmfs_inode_info *inode_info, u64 page_offset, bool *new)
{
	struct ephmfs_page *new_page;
	struct ephmfs_page *page;
	struct ephmfs_inode_dev *new_inode_dev;
	int ret;

	if (new)
		*new = false;
	/*
	 * Before we do an expensive allocate and zero operation, make sure
	 * another thread hasn't already done so
	 */
	spin_lock(&inode_info->lock);
	page = mtree_load(&inode_info->mt, page_offset);
	spin_unlock(&inode_info->lock);
	if (page)
		return page;

	/*
	 * Pre-allocate the inode_dev so that accounting doesn't fail after the
	 * new page is added to the maple tree.
	 */
	new_inode_dev = kmalloc(sizeof(*new_inode_dev), GFP_KERNEL);
	if (!new_inode_dev)
		return ERR_PTR(-ENOMEM);

	new_page = ephmfs_alloc_page(sbi, inode_info);
	if (!new_page) {
		kfree(new_inode_dev);
		return ERR_PTR(-ENOSPC);
	}

	/* Make sure a racing thread hasn't beat us to the punch */
	spin_lock(&inode_info->lock);
	page = mtree_load(&inode_info->mt, page_offset);
	if (page) {
		spin_unlock(&inode_info->lock);
		kfree(new_inode_dev);
		ephmfs_free_page(new_page, false);
		return page;
	}

	/* Record the file offset and inode before publishing the page into the tree. */
	spin_lock(&new_page->lock);
	new_page->page_offset = page_offset;
	new_page->inode = inode_info->inode;
	spin_unlock(&new_page->lock);
	ret = mtree_insert(&inode_info->mt, page_offset, new_page, GFP_ATOMIC);
	if (!ret)
		ephmfs_inode_add_page(inode_info, new_page, new_inode_dev);
	else
		kfree(new_inode_dev);
	spin_unlock(&inode_info->lock);
	if (ret) {
		ephmfs_free_page(new_page, false);
		return ERR_PTR(ret);
	}

	if (new)
		*new = true;
	return new_page;
}

/*
 * Callback invoked by dax_break_layout() while it waits for a mapped DAX page
 * to become idle. Drop the invalidate lock so the process holding the mapping
 * can unmap/unpin the page, then reacquire it before retrying.
 */
static void ephmfs_wait_dax_page(struct inode *inode)
{
	filemap_invalidate_unlock(inode->i_mapping);
	schedule();
	filemap_invalidate_lock(inode->i_mapping);
}

/*
 * Unmap [start, end) from all processes and remove the corresponding DAX
 * entries from the mapping, waiting for any outstanding page references to
 * drain. After this returns successfully the backing pages in the range are no
 * longer mapped and may be freed. Must be called with the inode's invalidate
 * lock held exclusively.
 */
static int ephmfs_break_layout(struct inode *inode, loff_t start, loff_t end)
{
	return dax_break_layout(inode, start, end, ephmfs_wait_dax_page);
}

static int ephmfs_unmap_pages(struct inode *inode)
{
	/* unmap the whole file */
	return ephmfs_break_layout(inode, 0, LLONG_MAX);
}

static void ephmfs_remap_pages(struct inode *inode)
{
	struct ephmfs_inode_info *info = EMFS_INODE(inode);
	struct ephmfs_sb_info *sbi = EMFS_SB(inode->i_sb);
	u64 page_shift = ilog2(sbi->page_size);
	struct mm_struct *mm = current->mm;
	struct ephmfs_page *page;
	struct vm_area_struct *vma;
	unsigned long index = 0;
	unsigned int fault_flags;
	unsigned long addr;
	bool unlocked;

	if (!mm)
		return;

	mmap_read_lock(mm);
	/*
	 * Go through every page that has been mapped in info->mt and trigger
	 * a fault for each one to map them again.
	 */
	while (true) {
		fault_flags = 0;
		unlocked = false;

		cond_resched();

		/* Find the next page in the maple tree */
		spin_lock(&info->lock);
		page = mt_find(&info->mt, &index, ULONG_MAX);
		if (!page) {
			spin_unlock(&info->lock);
			break;
		}
		addr = info->base_addr + (page->page_offset << page_shift);
		spin_unlock(&info->lock);

		/* Don't refault in revoked pages */
		if (READ_ONCE(page->revoked))
			continue;

		/* fixup_user_fault() may drop mmap_lock, so re-lookup each time */
		vma = vma_lookup(mm, addr);
		if (!vma || vma->vm_ops != &ephmfs_vm_ops ||
			file_inode(vma->vm_file) != inode) {
			/* The page is no longer mapped, so we can't remap it */
			continue;
		}
		if (vma->vm_flags & VM_WRITE)
			fault_flags |= FAULT_FLAG_WRITE;

		if (fixup_user_fault(mm, addr, fault_flags, &unlocked) == -EINTR)
			break;
	}
	mmap_read_unlock(mm);
}

static int ephmfs_iomap_begin(struct inode *inode, loff_t offset, loff_t length,
		unsigned int flags, struct iomap *iomap, struct iomap *srcmap)
{
	struct ephmfs_sb_info *sbi = EMFS_SB(inode->i_sb);
	struct ephmfs_inode_info *inode_info = EMFS_INODE(inode);
	struct ephmfs_page *page;
	bool new_page;
	u64 page_offset;
	u64 page_shift;

	page_shift = ilog2(sbi->page_size);
	page_offset = offset >> page_shift;

	iomap->flags = 0;
	iomap->offset = offset;
	iomap->length = min_t(u64, length, sbi->page_size);

	page = ephmfs_alloc_and_insert_page(sbi, inode_info, page_offset, &new_page);
	if (IS_ERR(page))
		return PTR_ERR(page);
	/* If a page has been revoked, there's little sense in mapping it again */
	if (READ_ONCE(page->revoked))
		return -EIO;

	if (new_page)
		iomap->flags |= IOMAP_F_NEW;
	iomap->type = IOMAP_MAPPED;
	iomap->addr = page->page_num << page_shift;
	iomap->dax_dev = page->dev_info->dax_dev;

	return 0;
}

const struct iomap_ops ephmfs_iomap_ops = {
	.iomap_begin = ephmfs_iomap_begin,
};

static void ephmfs_close(struct vm_area_struct *vma)
{
	struct inode *inode = file_inode(vma->vm_file);
	struct ephmfs_inode_info *info = EMFS_INODE(inode);

	spin_lock(&info->lock);
	if (info->owner && same_thread_group(info->owner, current)) {
		put_task_struct(info->owner);
		info->owner = NULL;
		info->base_addr = 0;
		info->attempt_count = 0;
	}
	spin_unlock(&info->lock);
}

static int ephmfs_mremap(struct vm_area_struct *vma)
{
	struct inode *inode = file_inode(vma->vm_file);
	struct ephmfs_inode_info *info = EMFS_INODE(inode);

	spin_lock(&info->lock);
	if (!info->owner || !same_thread_group(info->owner, current)) {
		spin_unlock(&info->lock);
		return -EPERM;
	}
	info->base_addr = vma->vm_start - (vma->vm_pgoff << PAGE_SHIFT);
	spin_unlock(&info->lock);

	return 0;
}

static vm_fault_t ephmfs_huge_fault(struct vm_fault *vmf, unsigned int order)
{
	struct inode *inode = file_inode(vmf->vma->vm_file);
	struct ephmfs_inode_info *info = EMFS_INODE(inode);
	struct ephmfs_sb_info *sbi = EMFS_SB(inode->i_sb);
	bool in_attempt;
	vm_fault_t result = 0;
	unsigned long pfn;

	/*
	 * Hold the invalidate lock shared across the fault so that hole-punch
	 * and truncate (which take it exclusively) cannot free a page out from
	 * under us while we are establishing a mapping for it.
	 */
	filemap_invalidate_lock_shared(inode->i_mapping);
	spin_lock(&info->lock);
	in_attempt = info->attempt_count > 0;
	spin_unlock(&info->lock);
	/*
	 * If we care about being in the attempt context for access, but we're
	 * not, then cause a SIGSEGV to indicate an illegal access. Otherwise,
	 * proceed as normal.
	 */
	if (in_attempt || !READ_ONCE(sbi->attempt_ioctl))
		result = dax_iomap_fault(vmf, order, &pfn, NULL, &ephmfs_iomap_ops);
	else
		result = VM_FAULT_SIGSEGV;
	filemap_invalidate_unlock_shared(inode->i_mapping);

	return result;
}

static vm_fault_t ephmfs_fault(struct vm_fault *vmf)
{
	return ephmfs_huge_fault(vmf, 0);
}

static struct vm_operations_struct ephmfs_vm_ops = {
	.close = ephmfs_close,
	.mremap = ephmfs_mremap,
	.fault = ephmfs_fault,
	.huge_fault = ephmfs_huge_fault,
	.page_mkwrite = ephmfs_fault,
	.pfn_mkwrite = ephmfs_fault,
};

static long ephmfs_attempt_on(struct inode *inode)
{
	struct ephmfs_inode_info *info = EMFS_INODE(inode);
	bool remap;

	spin_lock(&info->lock);
	if (!info->owner || !same_thread_group(info->owner, current)) {
		spin_unlock(&info->lock);
		return -EPERM;
	}
	remap = info->attempt_count == 0;
	info->attempt_count++;
	spin_unlock(&info->lock);

	/* Can't hold info->lock here because the fault path will take it */
	if (remap)
		ephmfs_remap_pages(inode);

	return 0;
}

static long ephmfs_attempt_off(struct inode *inode)
{
	struct ephmfs_inode_info *info = EMFS_INODE(inode);
	long ret = 0;

	filemap_invalidate_lock(inode->i_mapping);
	spin_lock(&info->lock);

	if (!info->owner || !same_thread_group(info->owner, current)) {
		ret = -EPERM;
		goto out_unlock;
	}

	if (info->attempt_count == 0) {
		ret = -EINVAL;
		goto out_unlock;
	} else if (info->attempt_count == 1) {
		spin_unlock(&info->lock);
		ret = ephmfs_unmap_pages(inode);
		spin_lock(&info->lock);
		if (ret)
			goto out_unlock;
		/*
		 * Check if we raced with ephmfs_close() while we let
		 * go of inode_info->lock and it zeroed the attempt
		 * count.
		 * No need to return error in this case.
		 */
		if (info->attempt_count == 0)
			goto out_unlock;
	}
	info->attempt_count--;

out_unlock:
	spin_unlock(&info->lock);
	filemap_invalidate_unlock(inode->i_mapping);
	return ret;
}

static long ephmfs_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct inode *inode = file_inode(file);
	struct ephmfs_sb_info *sbi = EMFS_SB(inode->i_sb);

	if (!READ_ONCE(sbi->attempt_ioctl))
		return -ENOTTY;

	switch (cmd) {
	case EPHMFS_IOCTL_ATTEMPT_ON:
		return ephmfs_attempt_on(inode);
	case EPHMFS_IOCTL_ATTEMPT_OFF:
		return ephmfs_attempt_off(inode);
	default:
		return -ENOTTY;
	}
}

static int ephmfs_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct inode *inode = file_inode(file);
	struct ephmfs_inode_info *info = EMFS_INODE(inode);

	/* Only allow mapping of regular files */
	if (!S_ISREG(inode->i_mode))
		return -EINVAL;

	spin_lock(&info->lock);
	if (info->owner) {
		spin_unlock(&info->lock);
		return -EBUSY;
	}
	info->owner = get_task_struct(current);
	info->base_addr = vma->vm_start - (vma->vm_pgoff << PAGE_SHIFT);
	spin_unlock(&info->lock);
	vma->vm_ops = &ephmfs_vm_ops;

	return 0;
}

static unsigned long ephmfs_get_unmapped_area(struct file *file,
	unsigned long addr, unsigned long len, unsigned long pgoff,
	unsigned long flags)
{
	return thp_get_unmapped_area(file, addr, len, pgoff, flags);
}

static long ephmfs_fallocate(struct file *file, int mode, loff_t offset, loff_t len)
{
	struct inode *inode = file_inode(file);
	struct ephmfs_inode_info *info = EMFS_INODE(inode);
	struct ephmfs_sb_info *sbi = EMFS_SB(inode->i_sb);
	struct ephmfs_page *page;
	u64 page_shift;
	u64 off;

	page_shift = ilog2(sbi->page_size);

	if (mode & FALLOC_FL_PUNCH_HOLE) {
		int ret;

		/*
		 * Unmap the range and drain any references before freeing the
		 * backing pages. Otherwise a process that still has the range
		 * mapped would keep accessing pages that have been returned to
		 * the device free list (and possibly reallocated to another
		 * inode). The invalidate lock keeps faults from re-establishing
		 * a mapping while we tear it down.
		 */
		filemap_invalidate_lock(inode->i_mapping);

		ret = ephmfs_break_layout(inode, offset, offset + len);
		if (ret) {
			filemap_invalidate_unlock(inode->i_mapping);
			return ret;
		}

		// Free pages in the desired range
		for (off = offset; off < offset + len; off += sbi->page_size) {
			u64 page_offset = off >> page_shift;

			spin_lock(&info->lock);
			page = mtree_erase(&info->mt, page_offset);
			if (page)
				ephmfs_inode_release_page(info, page);
			spin_unlock(&info->lock);
		}

		filemap_invalidate_unlock(inode->i_mapping);
		return 0;
	} else if (mode != 0) {
		return -EOPNOTSUPP;
	}

	// Allocate pages for the desired range
	filemap_invalidate_lock_shared(inode->i_mapping);
	for (off = offset; off < offset + len; off += sbi->page_size) {
		u64 page_offset = off >> page_shift;

		page = ephmfs_alloc_and_insert_page(sbi, info, page_offset, NULL);
		if (IS_ERR(page)) {
			filemap_invalidate_unlock_shared(inode->i_mapping);
			return PTR_ERR(page);
		}
	}
	filemap_invalidate_unlock_shared(inode->i_mapping);

	return 0;
}

const struct file_operations ephmfs_file_operations = {
	.unlocked_ioctl = ephmfs_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
	.mmap = ephmfs_mmap,
	.fop_flags = FOP_MMAP_SYNC,
	.fsync = noop_fsync,
	.splice_read = copy_splice_read,
	.splice_write = iter_file_splice_write,
	.llseek = generic_file_llseek,
	.get_unmapped_area = ephmfs_get_unmapped_area,
	.fallocate = ephmfs_fallocate,
};

/*
 * Free every backing page that lies entirely beyond @newsize. The page that
 * contains @newsize (if any) is kept. Caller must hold the invalidate lock and
 * must have already broken the DAX layout for the truncated range.
 */
static void ephmfs_truncate_pages(struct inode *inode, loff_t newsize)
{
	struct ephmfs_inode_info *info = EMFS_INODE(inode);
	struct ephmfs_sb_info *sbi = EMFS_SB(inode->i_sb);
	u64 page_shift = ilog2(sbi->page_size);
	/* First page index fully beyond the new size. */
	unsigned long index = (newsize + sbi->page_size - 1) >> page_shift;
	struct ephmfs_page *page;

	spin_lock(&info->lock);
	mt_for_each(&info->mt, page, index, ULONG_MAX) {
		mtree_erase(&info->mt, page->page_offset);
		ephmfs_inode_release_page(info, page);
	}
	spin_unlock(&info->lock);
}

static int ephmfs_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
			  struct iattr *attr)
{
	struct inode *inode = d_inode(dentry);
	int error;

	error = setattr_prepare(idmap, dentry, attr);
	if (error)
		return error;

	if ((attr->ia_valid & ATTR_SIZE) && attr->ia_size < inode->i_size) {
		/*
		 * Shrinking: unmap and free the backing pages beyond the new
		 * size. Hold the invalidate lock exclusively so faults cannot
		 * re-establish a mapping while we tear it down, and break the
		 * DAX layout before truncating the page cache (otherwise
		 * truncate_inode_pages would warn about leftover DAX entries)
		 * and before returning pages to the device.
		 */
		filemap_invalidate_lock(inode->i_mapping);

		error = ephmfs_break_layout(inode, attr->ia_size, LLONG_MAX);
		if (error) {
			filemap_invalidate_unlock(inode->i_mapping);
			return error;
		}

		truncate_setsize(inode, attr->ia_size);
		ephmfs_truncate_pages(inode, attr->ia_size);

		filemap_invalidate_unlock(inode->i_mapping);
	} else if (attr->ia_valid & ATTR_SIZE) {
		truncate_setsize(inode, attr->ia_size);
	}

	setattr_copy(idmap, inode, attr);
	mark_inode_dirty(inode);
	return 0;
}

const struct inode_operations ephmfs_file_inode_ops = {
	.getattr = simple_getattr,
	.setattr = ephmfs_setattr,
};

const struct address_space_operations ephmfs_aops = {
	.direct_IO = noop_direct_IO,
	.dirty_folio = noop_dirty_folio,
};

static struct inode *ephmfs_get_inode(struct super_block *sb, const struct inode *dir, umode_t mode, dev_t dev)
{
	struct inode *inode;
	struct ephmfs_inode_info *info;

	info = kzalloc(sizeof(struct ephmfs_inode_info), GFP_KERNEL);
	if (!info)
		return NULL;
	inode = new_inode(sb);
	if (!inode) {
		kfree(info);
		return NULL;
	}

	info->inode = inode;
	info->owner = NULL;
	info->base_addr = 0;
	info->attempt_count = 0;
	INIT_LIST_HEAD(&info->dev_list);
	spin_lock_init(&info->lock);
	mt_init(&info->mt);

	inode->i_ino = get_next_ino();
	inode_init_owner(&nop_mnt_idmap, inode, dir, mode);
	inode->i_mapping->a_ops = &ephmfs_aops;
	inode->i_flags |= S_DAX;
	inode->i_private = info;

	switch (mode & S_IFMT) {
	case S_IFREG:
		inode->i_op = &ephmfs_file_inode_ops;
		inode->i_fop = &ephmfs_file_operations;
		break;
	case S_IFDIR:
		inode->i_op = &ephmfs_dir_inode_ops;
		inode->i_fop = &simple_dir_operations;

		/* Directory inodes start off with a reference count of 2 (for "." entry) */
		inc_nlink(inode);
		break;
	default:
		/* Don't need to kfree info because that will happen in free_inode */
		iput(inode);
		return NULL;
	}

	return inode;
}

static int
ephmfs_mknod(struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry, umode_t mode, dev_t dev)
{
	struct inode *inode = ephmfs_get_inode(dir->i_sb, dir, mode, dev);
	if (!inode)
		return -ENOMEM;

	d_instantiate(dentry, inode);
	dget(dentry); /* Extra count for dentry */
	return 0;
}

static struct dentry *ephmfs_mkdir(struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry, umode_t mode)
{
	return ERR_PTR(-EINVAL);
}

static int ephmfs_create(struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry, umode_t mode, bool excl)
{
	return ephmfs_mknod(idmap, dir, dentry, mode | S_IFREG, 0);
}

static int ephmfs_symlink(struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry, const char *link)
{
	return -EINVAL;
}

static int ephmfs_tmpfile(struct mnt_idmap *idmap, struct inode *dir, struct file *filp, umode_t mode)
{
	struct inode *inode = ephmfs_get_inode(filp->f_path.dentry->d_sb, dir, S_IFREG | 0600, 0);
	if (!inode)
		return -ENOMEM;

	d_tmpfile(filp, inode);
	return finish_open_simple(filp, 0);
}

static const struct inode_operations ephmfs_dir_inode_ops = {
	.create  = ephmfs_create,
	.lookup  = simple_lookup,
	.link    = simple_link,
	.unlink  = simple_unlink,
	.symlink = ephmfs_symlink,
	.mkdir   = ephmfs_mkdir,
	.rmdir   = simple_rmdir,
	.mknod   = ephmfs_mknod,
	.rename  = simple_rename,
	.tmpfile = ephmfs_tmpfile,
};

static int ephmfs_statfs(struct dentry *dentry, struct kstatfs *buf)
{
	struct super_block *sb = dentry->d_sb;
	struct ephmfs_sb_info *sbi = EMFS_SB(sb);
	struct ephmfs_dev_info *dev_info;
	u64 num_pages = 0;
	u64 free_pages = 0;
	u64 revoked_pages = 0;

	down_read(&sbi->lock);

	list_for_each_entry(dev_info, &sbi->dax_devs, node) {
		spin_lock(&dev_info->lock);
		if (dev_info->removed) {
			spin_unlock(&dev_info->lock);
			continue;
		}
		num_pages += dev_info->num_pages;
		free_pages += dev_info->free_pages;
		revoked_pages += dev_info->revoked_pages;
		spin_unlock(&dev_info->lock);
	}

	buf->f_type = sb->s_magic;
	buf->f_bsize = PAGE_SIZE;
	buf->f_blocks = num_pages - revoked_pages;
	buf->f_bfree = free_pages;
	buf->f_bavail = free_pages;
	buf->f_files = LONG_MAX;
	buf->f_ffree = LONG_MAX;
	buf->f_namelen = NAME_MAX;

	up_read(&sbi->lock);

	return 0;
}

static void ephmfs_evict_inode(struct inode *inode)
{
	struct ephmfs_inode_info *info = EMFS_INODE(inode);
	struct ephmfs_page *page;
	unsigned long index = 0;

	dax_break_layout_final(inode);
	truncate_inode_pages_final(&inode->i_data);

	/*
	 * Free pages here rather than in free_inode because this runs
	 * sequentially with the removal of the inode, while free_inode is
	 * deferred.
	 */
	spin_lock(&info->lock);
	mt_for_each(&info->mt, page, index, ULONG_MAX)
		ephmfs_inode_release_page(info, page);
	spin_unlock(&info->lock);
	mtree_destroy(&info->mt);

	clear_inode(inode);
}

static void ephmfs_free_inode(struct inode *inode)
{
	struct ephmfs_inode_info *info = EMFS_INODE(inode);

	WARN_ON(!list_empty(&info->dev_list));

	if (info->owner)
		put_task_struct(info->owner);
	kfree(info);
	free_inode_nonrcu(inode);
}

static int ephmfs_show_options(struct seq_file *m, struct dentry *root)
{
	struct ephmfs_sb_info *sbi = EMFS_SB(root->d_sb);
	bool attempt_ioctl = READ_ONCE(sbi->attempt_ioctl);

	seq_printf(m, ",attempt_ioctl=%s", str_true_false(attempt_ioctl));
	return 0;
}

static const struct super_operations ephmfs_ops = {
	.statfs = ephmfs_statfs,
	.evict_inode = ephmfs_evict_inode,
	.free_inode = ephmfs_free_inode,
	.drop_inode = inode_just_drop,
	.show_options = ephmfs_show_options,
};

enum ephmfs_param {
	Opt_attempt_ioctl,
};

static const struct fs_parameter_spec ephmfs_fs_parameters[] = {
	fsparam_bool("attempt_ioctl", Opt_attempt_ioctl),
	{}
};

static int ephmfs_parse_param(struct fs_context *fc, struct fs_parameter *param)
{
	struct fs_parse_result result;
	bool *attempt_ioctl = fc->fs_private;
	int opt;

	opt = fs_parse(fc, ephmfs_fs_parameters, param, &result);
	if (opt < 0)
		return opt;

	switch (opt) {
	case Opt_attempt_ioctl:
		*attempt_ioctl = result.boolean;
		break;
	default:
		return -EINVAL;
	}

	return 0;
}

static const struct kobj_type ephmfs_kobj_type = {
	.sysfs_ops = &kobj_sysfs_ops,
};

static int ephmfs_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct inode *root_inode;
	struct ephmfs_sb_info *sbi;
	int err;

	sbi = kzalloc(sizeof(struct ephmfs_sb_info), GFP_KERNEL);
	if (!sbi)
		return -ENOMEM;
	sb->s_fs_info = sbi;

	sbi->page_size = PAGE_SIZE;
	sbi->attempt_ioctl = *(bool *)fc->fs_private;
	/*
	 * Proactive warning for when we allow different page sizes, since a
	 * the chunk size being less than the page size could be problematic
	 * as ephemeral memory could be added/revoked at a granularity smaller
	 * than the page size.
	 */
	WARN_ON(sbi->page_size > EPHMFS_CHUNK_SIZE);
	sbi->num_devs = 0;
	INIT_LIST_HEAD(&sbi->dax_devs);
	init_rwsem(&sbi->lock);

	kobject_init(&sbi->sysfs_kobj, &ephmfs_kobj_type);
	err = kobject_add(&sbi->sysfs_kobj, fs_kobj, "ephmfs");
	if (err) {
		pr_err("EphMFS: Failed to add sysfs kobject\n");
		return err; /* ephmfs_kill_sb cleans up */
	}
	sbi->wq = alloc_workqueue("ephmfs", WQ_UNBOUND | WQ_MEM_RECLAIM, 1);
	if (!sbi->wq) {
		pr_err("EphMFS: Failed to create workqueue\n");
		return -ENOMEM; /* ephmfs_kill_sb cleans up */
	}
	err = sysfs_create_file(&sbi->sysfs_kobj, &ephmfs_devs_attr.attr);
	if (err) {
		pr_err("EphMFS: Failed to create sysfs devs attribute\n");
		return err; /* ephmfs_kill_sb cleans up */
	}
	err = sysfs_create_file(&sbi->sysfs_kobj, &ephmfs_remove_attr.attr);
	if (err) {
		pr_err("EphMFS: Failed to create sysfs remove attribute\n");
		return err; /* ephmfs_kill_sb cleans up */
	}
	err = sysfs_create_file(&sbi->sysfs_kobj, &ephmfs_revoke_attr.attr);
	if (err) {
		pr_err("EphMFS: Failed to create sysfs revoke attribute\n");
		return err; /* ephmfs_kill_sb cleans up */
	}

	sb->s_maxbytes = MAX_LFS_FILESIZE;
	sb->s_magic = 0xE1E2E3E4;
	sb->s_op = &ephmfs_ops;
	sb->s_time_gran = 1;
	sb->s_blocksize = PAGE_SIZE;
	sb->s_blocksize_bits = PAGE_SHIFT;

	root_inode = ephmfs_get_inode(sb, NULL, S_IFDIR | 0755, 0);
	sb->s_root = d_make_root(root_inode);
	if (!sb->s_root) {
		pr_err("EphMFS: Failed to add make root inode\n");
		err = -ENOMEM;
		return err; /* ephmfs_kill_sb cleans up */
	}

	return 0;
}

static int ephmfs_get_tree(struct fs_context *fc)
{
	return get_tree_single(fc, ephmfs_fill_super);
}

static void ephmfs_free_fc(struct fs_context *fc)
{
	kfree(fc->fs_private);
}

static int ephmfs_reconfigure(struct fs_context *fc)
{
	struct ephmfs_sb_info *sbi = EMFS_SB(fc->root->d_sb);
	bool attempt_ioctl = *(bool *)fc->fs_private;

	WRITE_ONCE(sbi->attempt_ioctl, attempt_ioctl);
	return 0;
}

static const struct fs_context_operations ephmfs_context_ops = {
	.parse_param = ephmfs_parse_param,
	.get_tree = ephmfs_get_tree,
	.free = ephmfs_free_fc,
	.reconfigure = ephmfs_reconfigure,
};

static int ephmfs_init_fs_context(struct fs_context *fc)
{
	fc->ops = &ephmfs_context_ops;
	fc->fs_private = kmalloc(sizeof(bool), GFP_KERNEL);
	if (!fc->fs_private)
		return -ENOMEM;
	if (fc->purpose == FS_CONTEXT_FOR_RECONFIGURE)
		*(bool *)fc->fs_private = EMFS_SB(fc->root->d_sb)->attempt_ioctl;
	else
		/* Default for attempt_ioctl is false */
		*(bool *)fc->fs_private = false;
	return 0;
}

static void ephmfs_kill_sb(struct super_block *sb)
{
	struct ephmfs_dev_info *dev_info, *tmp;
	struct ephmfs_sb_info *sbi = EMFS_SB(sb);

	/*
	 * Must evict inodes before freeing the dev_info structures because
	 * eviction releases each inode's pages back into dev_info.
	 */
	kill_anon_super(sb);

	/*
	 * kill_sb is still called if fill_super failed, so we have to guard
	 * against sbi being NULL.
	 */
	if (!sbi)
		return;

	kobject_put(&sbi->sysfs_kobj);

	/*
	 * Stop holder callbacks before draining the workqueue. A callback can
	 * queue removal work through ephmfs_dev_info_try_remove(), which must
	 * not happen once the workqueue is destroyed. Once every holder is
	 * released and its callbacks have finished, nothing can queue more
	 * work. Holding sbi->lock keeps the removal worker from freeing a
	 * device we are looking at.
	 */
	down_read(&sbi->lock);
	list_for_each_entry(dev_info, &sbi->dax_devs, node)
		ephmfs_release_dax_holder(dev_info);
	up_read(&sbi->lock);
	/*
	 * Wait for any remaining ephmfs_notify_failure() callbacks to finish
	 * before destroying the workqueue
	 */
	ephmfs_notify_barrier();

	/* Make sure all pending items in the workqueue have finished */
	if (sbi->wq) {
		drain_workqueue(sbi->wq);
		destroy_workqueue(sbi->wq);
	}

	/* Free all dax device info structures */
	list_for_each_entry_safe(dev_info, tmp, &sbi->dax_devs, node) {
		remove_dev_info(dev_info);
	}
	kfree(sbi);
}

// Populates dev_info with the information from the dax device represented by bdev_file.
// Should be called with sbi->lock held with write access.
static int ephmfs_populate_dev_info(struct ephmfs_dev_info *dev_info,
	struct dax_device *dax_dev, struct ephmfs_sb_info *sbi)
{
	long num_base_pages;
	long num_pages;
	int dax_lock_id;
	long i;

	pr_err("EphMFS: Populating device info for dax device %s\n", dev_info->dev_name);
	dev_info->dax_dev = dax_dev;
	dev_info->sbi = sbi;
	if (!dev_info->dax_dev) {
		pr_err("EphMFS: Failed to get dax device for block device\n");
		return -ENODEV;
	}

	// Determine how many pages are in the device
	dax_lock_id = dax_read_lock();
	num_base_pages = dax_direct_access(dev_info->dax_dev, 0, LONG_MAX / PAGE_SIZE,
		DAX_ACCESS, &dev_info->kaddr, &dev_info->pfn);
	dax_read_unlock(dax_lock_id);
	if (num_base_pages <= 0) {
		pr_err("EphMFS: Failed to access dax device for block device\n");
		return num_base_pages < 0 ? num_base_pages : -EIO;
	}
	num_pages = num_base_pages / (sbi->page_size / PAGE_SIZE);

	INIT_LIST_HEAD(&dev_info->free_list);
	INIT_LIST_HEAD(&dev_info->active_list);
	spin_lock_init(&dev_info->lock);

	dev_info->pages = vcalloc(num_pages, sizeof(struct ephmfs_page));
	if (!dev_info->pages) {
		pr_err("EphMFS: Failed to allocate ephmfs_page structures for dax device\n");
		return -ENOMEM;
	}
	/* Freed by the caller's error path if a later step fails */
	dev_info->unmapped_chunks = bitmap_zalloc(
		DIV_ROUND_UP(num_pages, EPHMFS_CHUNK_SIZE / sbi->page_size),
		GFP_KERNEL);
	if (!dev_info->unmapped_chunks) {
		pr_err("EphMFS: Failed to allocate unmapped chunk bitmap for dax device\n");
		return -ENOMEM;
	}
	/* Initially place all pages on the free list */
	for (i = 0; i < num_pages; i++) {
		struct ephmfs_page *page = &dev_info->pages[i];
		page->page_num = i;
		page->inode = NULL;
		page->dev_info = dev_info;
		page->revoked = false;
		page->on_free_list = true;
		spin_lock_init(&page->lock);
		list_add(&page->node, &dev_info->free_list);
	}
	dev_info->num_pages = num_pages;
	dev_info->free_pages = num_pages;
	dev_info->revoked_pages = 0;

	return 0;
}

static bool ephmfs_page_revoked_on(struct ephmfs_page *page,
				   struct ephmfs_dev_info *dev_info)
{
	return READ_ONCE(page->revoked) && page->dev_info == dev_info;
}

static void ephmfs_unmap_revoked_inode(struct inode *inode,
				       struct ephmfs_dev_info *dev_info,
				       u64 first, u64 last)
{
	struct ephmfs_inode_info *info = EMFS_INODE(inode);
	struct address_space *mapping = inode->i_mapping;
	u64 page_shift = ilog2(dev_info->sbi->page_size);
	unsigned long index;
	unsigned long run_start = ULONG_MAX, run_end = 0;
	struct ephmfs_page *page;

	filemap_invalidate_lock(mapping);

	/*
	 * One unmap, so there will only be one TLB flush per VMA.
	 * If there are healthy pages in between, their mappings will be fixed
	 * up on their next fault.
	 */
	unmap_mapping_range(mapping, first << page_shift,
			    (loff_t)(last - first + 1) << page_shift, 0);

	/*
	 * Calls to dax_delete_mapping_range cannot include healthy pages, so
	 * we have to find each contiguous run of revoked pages.
	 * No info->lock for the walk: writers to info->mt hold the invalidate
	 * lock, or are evicting the inode, which our reference prevents.
	 */
	index = first;
	mt_for_each(&info->mt, page, index, last) {
		if (ephmfs_page_revoked_on(page, dev_info) &&
		    page->page_offset == run_end &&
		    run_start != ULONG_MAX) {
			/* Extend the current run */
			run_end++;
			continue;
		}
		if (run_start != ULONG_MAX) {
			/* Delete the last run */
			dax_delete_mapping_range(mapping,
						 run_start << page_shift,
						 (run_end << page_shift) - 1);
			cond_resched();
		}
		/* Start the new run */
		run_start = ephmfs_page_revoked_on(page, dev_info) ?
			page->page_offset : ULONG_MAX;
		run_end = page->page_offset + 1;
	}
	/* Cleanup the last run */
	if (run_start != ULONG_MAX)
		dax_delete_mapping_range(mapping, run_start << page_shift,
					 (run_end << page_shift) - 1);

	filemap_invalidate_unlock(mapping);
}

/*
 * Revoke pages [start, end) of dev_info and unmap every revoked page of
 * dev_info from the files using them.
 */
static void ephmfs_revoke_range(struct ephmfs_dev_info *dev_info,
				u64 start, u64 end)
{
	struct ephmfs_revoke_inode {
		struct inode *inode;
		u64 first_page;
		u64 last_page;
	};
	u64 chunk_pages = EPHMFS_CHUNK_SIZE / dev_info->sbi->page_size;
	struct maple_tree inodes; /* Unique inodes that use this device */
	struct ephmfs_revoke_inode *revoke_inode;
	struct inode *inode;
	unsigned long key;

	/*
	 * ephmfs_revoke_page() revokes whole chunks, so visit every page of
	 * them, so every file using a revoked page gets unmapped.
	 */
	start = round_down(start, chunk_pages);
	end = min(round_up(end, chunk_pages), dev_info->num_pages);

	mt_init(&inodes);

	/* Mark each individual ephmfs_page as revoked and collect unique inodes */
	for (u64 i = start; i < end; i++) {
		struct ephmfs_page *page = &dev_info->pages[i];
		u64 page_offset;

		if (!(i & (chunk_pages - 1))) {
			/* An earlier call already revoked and unmapped it */
			if (test_bit_acquire(i / chunk_pages, dev_info->unmapped_chunks)) {
				i += chunk_pages - 1;
				continue;
			}
			cond_resched();
		}

		ephmfs_revoke_page(page, false);

		spin_lock(&page->lock);
		inode = page->inode;
		page_offset = page->page_offset;
		/* Only this loop modifies the tree, so the mtree lookup is
		 * exact */
		revoke_inode = inode ?
			mtree_load(&inodes, (unsigned long)inode) : NULL;
		if (inode && revoke_inode) {
			inode = NULL; /* Already added to the tree */
			revoke_inode->first_page = min(revoke_inode->first_page,
				page_offset);
			revoke_inode->last_page = max(revoke_inode->last_page,
				page_offset);
		} else if (inode)
			inode = igrab(inode);
		spin_unlock(&page->lock);

		if (!inode)
			continue;

		revoke_inode = kmalloc(sizeof(*revoke_inode),
			GFP_KERNEL | __GFP_NOWARN);
		if (!revoke_inode)
			goto fallback;

		revoke_inode->inode = inode;
		revoke_inode->first_page = page_offset;
		revoke_inode->last_page = page_offset;
		if (mtree_insert(&inodes, (unsigned long)inode, revoke_inode,
				 GFP_KERNEL | __GFP_NOWARN))
			goto fallback;

		continue;
fallback:
		/*
		 * Can't insert into the tree, so unmap just this page now.
		 * Its pages revoked later in this loop try to insert it again,
		 * or come back here.
		 */
		kfree(revoke_inode);
		ephmfs_unmap_revoked_inode(inode, dev_info, page_offset,
			page_offset);
		iput(inode);
	}

	key = 0;
	mt_for_each(&inodes, revoke_inode, key, ULONG_MAX) {
		ephmfs_unmap_revoked_inode(revoke_inode->inode, dev_info,
			revoke_inode->first_page, revoke_inode->last_page);
		iput(revoke_inode->inode);
		kfree(revoke_inode);
		cond_resched();
	}
	mtree_destroy(&inodes);

	/*
	 * Every page of these chunks is now revoked and unmapped from every
	 * file. Revoked pages are never mapped again, so later calls can skip
	 * them.
	 */
	smp_mb__before_atomic();
	for (u64 c = start / chunk_pages; c < DIV_ROUND_UP(end, chunk_pages); c++)
		set_bit(c, dev_info->unmapped_chunks);
}

static int ephmfs_notify_failure(struct dax_device *dax_dev, u64 off, u64 len, int mf_flags)
{
	struct ephmfs_dev_info *dev_info;
	u64 page_shift;
	u64 dev_bytes;
	u64 start;
	u64 end;

	/*
	 * Hold ephmfs_notify_sem until we are done with dev_info, and only
	 * look up the holder after taking it. See ephmfs_notify_sem.
	 */
	down_read(&ephmfs_notify_sem);
	dev_info = dax_holder(dax_dev);
	if (!dev_info) {
		up_read(&ephmfs_notify_sem);
		return 0;
	}

	page_shift = ilog2(dev_info->sbi->page_size);
	dev_bytes = dev_info->num_pages << page_shift;
	if (off >= dev_bytes)
		goto out;
	/*
	 * kill_dax() passes len = U64_MAX, so clamp len to the device size.
	 * Otherwise, off + len could overflow.
	 */
	len = min(len, dev_bytes - off);
	/* Round outwards: a page that is only partly in the range is affected */
	start = off >> page_shift;
	end = round_up(off + len, dev_info->sbi->page_size) >> page_shift;

	/*
	 * A real memory failure: poison the reported pfns. When the holder
	 * handles the failure, memory_failure() leaves poisoning to it.
	 * Revocation (MF_MEM_PRE_REMOVE) leaves the memory intact, so nothing
	 * is poisoned.
	 */
	if (!(mf_flags & MF_MEM_PRE_REMOVE)) {
		u64 last = DIV_ROUND_UP(off + len, PAGE_SIZE);

		for (u64 p = PHYS_PFN(off); p < last; p++)
			SetPageHWPoison(pfn_to_page(dev_info->pfn + p));
	}

	ephmfs_revoke_range(dev_info, start, end);

out:
	ephmfs_dev_info_try_remove(dev_info, true);
	up_read(&ephmfs_notify_sem);
	return 0;
}

static const struct dax_holder_operations ephmfs_dax_holder_ops = {
	.notify_failure = ephmfs_notify_failure,
};

static ssize_t ephmfs_devs_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	struct ephmfs_sb_info *sbi = container_of(kobj, struct ephmfs_sb_info, sysfs_kobj);
	ssize_t len = 0;

	down_read(&sbi->lock);
	struct ephmfs_dev_info *dev_info;
	list_for_each_entry(dev_info, &sbi->dax_devs, node) {
		bool removed;
		spin_lock(&dev_info->lock);
		removed = dev_info->removed;
		spin_unlock(&dev_info->lock);
		if (removed)
			continue;

		len += scnprintf(buf + len, PAGE_SIZE - len, "%s\n", dev_info->dev_name);
	}
	up_read(&sbi->lock);

	return len;
}

/*
 * From John Groves
 * https://lore.kernel.org/linux-fsdevel/86694a1a663ab0b6e8e35c7b187f5ad179103482.1714409084.git.john@groves.net/
 */
static int
lookup_daxdev(char *pathname, dev_t *devno)
{
	struct inode *inode;
	struct path path;
	int err;

	if (!pathname || !*pathname || !devno)
		return -EINVAL;

	err = kern_path(pathname, LOOKUP_FOLLOW, &path);
	if (err)
		return err;

	inode = d_backing_inode(path.dentry);
	if (!S_ISCHR(inode->i_mode)) {
		err = -EINVAL;
		goto out_path_put;
	}

	if (!may_open_dev(&path)) {
		err = -EACCES;
		goto out_path_put;
	}

	/* If it's dax, i_rdev is struct dax_device */
	*devno = inode->i_rdev;

out_path_put:
	path_put(&path);
	return err;
}

static int ephmfs_attach_dax_device(char *path, struct ephmfs_sb_info *sbi,
	struct ephmfs_dev_info *dev_info)
{
	struct dax_device *dax_dev;
	dev_t devno;
	int err;

	err = lookup_daxdev(path, &devno);
	if (err) {
		pr_err("EphMFS: Failed to lookup dax device by path %s (err=%d)\n", path, err);
		return err;
	}

	dax_dev = dax_dev_get(devno);
	if (!dax_dev) {
		pr_err("EphMFS: Failed to get dax device for devno %llu\n", (unsigned long long)devno);
		return -ENODEV;
	}

	err = ephmfs_populate_dev_info(dev_info, dax_dev, sbi);
	if (err) {
		pr_err("EphMFS: Failed to populate device info for devno %llu (err=%d)\n", (unsigned long long)devno, err);
		goto put_dax_dev;
	}

	err = fs_dax_get(dax_dev, dev_info, &ephmfs_dax_holder_ops);
	if (err) {
		pr_err("EphMFS: Failed to get dax device for devno %llu (err=%d)\n", (unsigned long long)devno, err);
		goto put_dax_dev;
	}

	/*
	 * dax_dev_get and fs_dax_get both take a reference to dax_dev, so drop
	 * one now.
	 */
	put_dax(dax_dev);

	return 0;

put_dax_dev:
	vfree(dev_info->pages);
	dev_info->pages = NULL;
	bitmap_free(dev_info->unmapped_chunks);
	dev_info->unmapped_chunks = NULL;
	fs_put_dax(dax_dev, dev_info);
	return err;
}

static char *ephmfs_parse_dev_name(const char *buf, size_t count)
{
	char *dev_name;

	if (count == 0)
		return ERR_PTR(-EINVAL);

	dev_name = kmalloc(count + 1, GFP_KERNEL);
	if (!dev_name)
		return ERR_PTR(-ENOMEM);
	strncpy(dev_name, buf, count);
	dev_name[count] = '\0';
	if (dev_name[count - 1] == '\n')
		dev_name[count - 1] = '\0';

	return dev_name;
}

static ssize_t ephmfs_devs_store(struct kobject *kobj, struct kobj_attribute *attr, const char *buf, size_t count)
{
	char *dev_name;
	struct ephmfs_sb_info *sbi;
	struct ephmfs_dev_info *dev_info;
	int err;

	dev_name = ephmfs_parse_dev_name(buf, count);
	if (IS_ERR(dev_name))
		return PTR_ERR(dev_name);
	pr_err("EphMFS: Adding device %s\n", dev_name);

	sbi = container_of(kobj, struct ephmfs_sb_info, sysfs_kobj);

	down_write(&sbi->lock);
	// Make sure the device hasn't already been added
	list_for_each_entry(dev_info, &sbi->dax_devs, node) {
		if (strcmp(dev_info->dev_name, dev_name) == 0) {
			err = -EEXIST;
			goto unlock;
		}
	}

	dev_info = kzalloc(sizeof(struct ephmfs_dev_info), GFP_KERNEL);
	if (!dev_info) {
		err = -ENOMEM;
		goto unlock;
	}
	dev_info->dev_name = dev_name;
	dev_info->removed = false;
	dev_info->in_use_pages = 0;
	INIT_WORK(&dev_info->remove_work, ephmfs_remove_dev_info_work_fn);

	err = ephmfs_attach_dax_device(dev_name, sbi, dev_info);
	if (err) {
		pr_err("EphMFS: Failed to open dax device for %s\n", dev_name);
		goto free_dev_info;
	}

	list_add(&dev_info->node, &sbi->dax_devs);
	sbi->num_devs++;

	up_write(&sbi->lock);

	return count;

free_dev_info:
	kfree(dev_info);
unlock:
	up_write(&sbi->lock);
	kfree(dev_name);
	return err;
}

static struct kobj_attribute ephmfs_devs_attr =
__ATTR(devs, 0644, ephmfs_devs_show, ephmfs_devs_store);

static ssize_t ephmfs_revoke_remove_common(struct kobject *kobj,
					   struct kobj_attribute *attr,
					   const char *buf, size_t count,
					   bool revoke)
{
	char *dev_name;
	struct ephmfs_sb_info *sbi;
	struct ephmfs_dev_info *dev_info;
	bool dev_info_found = false;
	bool removable;
	u64 dev_size;
	int err = 0;

	dev_name = ephmfs_parse_dev_name(buf, count);
	if (IS_ERR(dev_name))
		return PTR_ERR(dev_name);

	sbi = container_of(kobj, struct ephmfs_sb_info, sysfs_kobj);

	down_read(&sbi->lock);
	list_for_each_entry(dev_info, &sbi->dax_devs, node) {
		if (strcmp(dev_info->dev_name, dev_name) == 0) {
			dev_info_found = true;
			break;
		}
	}
	if (!dev_info_found) {
		err = -ENOENT;
		up_read(&sbi->lock);
		goto out;
	}

	spin_lock(&dev_info->lock);
	if (dev_info->removed) {
		err = -ENOENT;
		spin_unlock(&dev_info->lock);
		up_read(&sbi->lock);
		goto out;
	}
	/*
	 * Increment in_use_pages to pin the device, preventing others from
	 * removing it after we drop the sbi lock.
	 */
	dev_info->in_use_pages++;
	spin_unlock(&dev_info->lock);
	up_read(&sbi->lock);

	/* sbi lock is dropped, so this won't deadlock */
	if (revoke) {
		dev_size = dev_info->num_pages * sbi->page_size;
		/*
		 * Calls ephmfs_dev_info_try_remove() internally, but we
		 * incremented in_use_pages, so it won't fire
		 */
		err = ephmfs_notify_failure(dev_info->dax_dev, 0, dev_size,
					    MF_MEM_PRE_REMOVE);
	}

	/* Now, we can remove the device */
	spin_lock(&dev_info->lock);
	dev_info->in_use_pages--;
	removable = ephmfs_dev_info_try_remove_locked(dev_info, revoke);
	spin_unlock(&dev_info->lock);

	/*
	 * A revoke that succeeded is not an error if the device could not be
	 * removed yet, e.g., because files still hold pages on it. It is
	 * removed when the last of those pages is freed. A remove request, on
	 * the other hand, did not do what was asked if the device is in use.
	 */
	if (!revoke && !removable)
		err = -EBUSY;

out:
	kfree(dev_name);
	return err ? err : count;
}

static ssize_t ephmfs_remove_store(struct kobject *kobj,
				   struct kobj_attribute *attr,
				   const char *buf, size_t count)
{
	return ephmfs_revoke_remove_common(kobj, attr, buf, count, false);
}

static struct kobj_attribute ephmfs_remove_attr =
__ATTR(remove, 0200, NULL, ephmfs_remove_store);

static ssize_t ephmfs_revoke_store(struct kobject *kobj,
				   struct kobj_attribute *attr,
				   const char *buf, size_t count)
{
	return ephmfs_revoke_remove_common(kobj, attr, buf, count, true);
}

static struct kobj_attribute ephmfs_revoke_attr =
__ATTR(revoke, 0200, NULL, ephmfs_revoke_store);

static struct file_system_type ephmfs_type = {
	.owner = THIS_MODULE,
	.name = "EphMFS",
	.init_fs_context = ephmfs_init_fs_context,
	.kill_sb = ephmfs_kill_sb,
	.fs_flags = FS_USERNS_MOUNT,
};

static int __init ephmfs_init(void)
{
	return register_filesystem(&ephmfs_type);
}
module_init(ephmfs_init);

static void __exit ephmfs_exit(void)
{
	unregister_filesystem(&ephmfs_type);
}
module_exit(ephmfs_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Bijan Tabatabai");
MODULE_DESCRIPTION("EphMFS: Filesystem used by Consumer VMs of ephemeral memory");
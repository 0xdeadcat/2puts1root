# 2puts1root

bcm2835-isp LENS_SHADING control drops a dma_buf reference twice when the vc_sm import fails. two ioctls free the file, the dma_buf, and the backing pages while userspace still maps them. the freed pages get reallocated as L3 page tables, giving userspace direct PTE read/write. rewrite entry PFN fields to map arbitrary physical memory, find the kernel image by a relocated pointer pair, overwrite modprobe_path, trigger request_module with an unused socket family. root shell on your tty. stock bookworm, kernel 6.18.60+rpt-rpi-v8, unprivileged.

## the bug

```c
// drivers/staging/vc04_services/bcm2835-isp/bcm2835-v4l2-isp.c

case V4L2_CID_USER_BCM2835_ISP_LENS_SHADING:
{
    v4l2_ls = (struct bcm2835_isp_lens_shading *)ctrl->p_new.p_u8;
    dmabuf = dma_buf_get(v4l2_ls->dmabuf);        // :792  +1

    if (dmabuf != dev->last_ls_dmabuf)
        ret = map_ls_table(dev, dmabuf, v4l2_ls); // :795

    dma_buf_put(dmabuf);                          // :811  -1 always
    break;
}

static int map_ls_table(...)
{
    ret = vc_sm_cma_import_dmabuf(dmabuf, &vcsm_handle);
    if (ret) {
        dma_buf_put(dmabuf);                      // :743  -1 on failure
        return ret;
    }
    ...
}
```

import fails for any non-contiguous buffer. a 16KB `/dev/dma_heap/system` alloc qualifies. net: one ref gone per ioctl.

## fix

drop the `dma_buf_put` inside `map_ls_table`'s error path.

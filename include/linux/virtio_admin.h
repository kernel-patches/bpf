/* SPDX-License-Identifier: GPL-2.0-only
 *
 * Header file for virtio admin operations
 */

#ifndef _LINUX_VIRTIO_ADMIN_H
#define _LINUX_VIRTIO_ADMIN_H

#include <linux/bug.h>
#include <linux/types.h>
#include <linux/byteorder/generic.h>
#include <uapi/linux/virtio_pci.h>

struct virtio_device;

/**
 * virtio_cap_in_list - Check if a capability is supported in the capability list
 * @cap_list: Pointer to capability list structure containing supported_caps array
 * @cap: Capability ID to check
 *
 * The cap_list contains a supported_caps array of little-endian 64-bit integers
 * where each bit represents a capability. Bit 0 of the first element represents
 * capability ID 0, bit 1 represents capability ID 1, and so on.
 *
 * Return: true if capability is supported, false otherwise
 */
static inline bool virtio_cap_in_list(
	const struct virtio_admin_cmd_query_cap_id_result *cap_list, u16 cap)
{
	BUILD_BUG_ON(cap > VIRTIO_ADMIN_MAX_CAP);
	return !!(1 & (le64_to_cpu(cap_list->supported_caps[cap / 64]) >>
		       (cap % 64)));
}

/**
 * virtio_admin_cap_id_list_query - Query the list of available capability IDs
 * @vdev: The virtio device to query
 * @data: Pointer to result structure (must be zero-initialized and heap allocated)
 *
 * This function queries the virtio device for the list of available capability
 * IDs that can be used with virtio_admin_cap_get() and virtio_admin_cap_set().
 * The result is stored in the provided data structure.
 *
 * Return: 0 on success, -EOPNOTSUPP if the device doesn't support admin
 * operations or capability queries, or a negative error code on other failures.
 */
int virtio_admin_cap_id_list_query(struct virtio_device *vdev,
				   struct virtio_admin_cmd_query_cap_id_result *data);

/**
 * virtio_admin_cap_get - Get capability data for a specific capability ID
 * @vdev: The virtio device
 * @id: Capability ID to retrieve
 * @caps: Pointer to capability data structure (must be zero-initialized and heap allocated)
 * @cap_size: Size of the capability data structure
 *
 * This function retrieves a specific capability from the virtio device.
 * The capability data is stored in the provided buffer. The caller must
 * ensure the buffer is large enough to hold the capability data.
 *
 * Return: 0 on success, -EOPNOTSUPP if the device doesn't support admin
 * operations or capability retrieval, or a negative error code on other failures.
 */
int virtio_admin_cap_get(struct virtio_device *vdev,
			 u16 id,
			 void *caps,
			 size_t cap_size);

/**
 * virtio_admin_cap_set - Set capability data for a specific capability ID
 * @vdev: The virtio device
 * @id: Capability ID to set
 * @caps: Pointer to capability data structure (must be heap allocated)
 * @cap_size: Size of the capability data structure
 *
 * This function sets a specific capability on the virtio device.
 * The capability data is read from the provided buffer and applied
 * to the device. The device may validate the capability data before
 * applying it.
 *
 * Return: 0 on success, -EOPNOTSUPP if the device doesn't support admin
 * operations or capability setting, or a negative error code on other failures.
 */
int virtio_admin_cap_set(struct virtio_device *vdev,
			 u16 id,
			 const void *caps,
			 size_t cap_size);

/**
 * virtio_admin_obj_create - Create an object on a virtio device
 * @vdev: the virtio device
 * @obj_type: type of object to create
 * @obj_id: ID for the new object
 * @group_type: administrative group type for the operation
 * @group_member_id: member identifier within the administrative group
 * @obj_specific_data: object-specific data for creation
 * @obj_specific_data_size: size of the object-specific data in bytes
 *
 * Creates a new object on the virtio device with the specified type and ID.
 * The object may require object-specific data for proper initialization.
 *
 * Return: 0 on success, -EOPNOTSUPP if the device doesn't support admin
 * operations or object creation, or a negative error code on other failures.
 */
int virtio_admin_obj_create(struct virtio_device *vdev,
			    u16 obj_type,
			    u32 obj_id,
			    u16 group_type,
			    u64 group_member_id,
			    const void *obj_specific_data,
			    size_t obj_specific_data_size);

/**
 * virtio_admin_obj_destroy - Destroy an object on a virtio device
 * @vdev: the virtio device
 * @obj_type: type of object to destroy
 * @obj_id: ID of the object to destroy
 * @group_type: administrative group type for the operation
 * @group_member_id: member identifier within the administrative group
 *
 * Destroys an existing object on the virtio device with the specified type
 * and ID.
 *
 * Return: 0 on success, -EOPNOTSUPP if the device doesn't support admin
 * operations, or a negative error code on other failures.
 */
int virtio_admin_obj_destroy(struct virtio_device *vdev,
			     u16 obj_type,
			     u32 obj_id,
			     u16 group_type,
			     u64 group_member_id);

#endif /* _LINUX_VIRTIO_ADMIN_H */

// SPDX-License-Identifier: GPL-2.0-only
//
// Framework for Ethernet Power Sourcing Equipment
//
// Copyright (c) 2022 Pengutronix, Oleksij Rempel <kernel@pengutronix.de>
//

#include <linux/device.h>
#include <linux/ethtool.h>
#include <linux/ethtool_netlink.h>
#include <linux/leds.h>
#include <linux/of.h>
#include <linux/phy.h>
#include <linux/pse-pd/pse.h>
#include <linux/regulator/driver.h>
#include <linux/regulator/machine.h>
#include <linux/rtnetlink.h>
#include <linux/workqueue.h>
#include <net/net_trackers.h>

#define PSE_PW_D_LIMIT INT_MAX

/* Fast enough for PD events, low load on the I2C bus */
#define PSE_POLL_INTERVAL_MS 500

/* Fast enough for a person looking at an LED */
#define PSE_LED_REFRESH_MS 1000

/**
 * struct pse_poll - poll state of a PSE controller
 * @pcdev: the polled PSE controller
 * @work: delayed work that polls the controller
 * @desc: copy of the driver's event description
 * @notifs: per-PI events of the current poll
 * @notifs_mask: PIs with events in the current poll
 * @err: 0 if the last poll worked, else the first error since then, to
 *	 log only changes
 */
struct pse_poll {
	struct pse_controller_dev *pcdev;
	struct delayed_work work;
	struct pse_irq_desc desc;
	unsigned long *notifs;
	unsigned long *notifs_mask;
	int err;
};

static DEFINE_MUTEX(pse_list_mutex);
static LIST_HEAD(pse_controller_list);
static DEFINE_XARRAY_ALLOC(pse_pw_d_map);
static DEFINE_MUTEX(pse_pw_d_mutex);

/**
 * struct pse_control - a PSE control
 * @pcdev: a pointer to the PSE controller device
 *         this PSE control belongs to
 * @ps: PSE PI supply of the PSE control
 * @list: list entry for the pcdev's PSE controller list
 * @id: ID of the PSE line in the PSE controller device
 * @refcnt: Number of gets of this pse_control
 * @attached_phydev: PHY device pointer attached by the PSE control, or NULL
 *                   when several PHYs share the PI. Read it only under
 *                   pse_list_mutex.
 */
struct pse_control {
	struct pse_controller_dev *pcdev;
	struct regulator *ps;
	struct list_head list;
	unsigned int id;
	struct kref refcnt;
	struct phy_device *attached_phydev;
};

/**
 * struct pse_power_domain - a PSE power domain
 * @id: ID of the power domain
 * @refcnt: Number of gets of this pse_power_domain
 * @budget_eval_strategy: Current power budget evaluation strategy of the
 *			  power domain
 * @pis: PIs that use the power domain, under pse_pw_d_mutex. The supply
 *	 handles of their regulators all point at the same supply.
 */
struct pse_power_domain {
	int id;
	struct kref refcnt;
	u32 budget_eval_strategy;
	struct list_head pis;
};

static int of_load_single_pse_pi_pairset(struct device_node *node,
					 struct pse_pi *pi,
					 int pairset_num)
{
	struct device_node *pairset_np;
	const char *name;
	int ret;

	ret = of_property_read_string_index(node, "pairset-names",
					    pairset_num, &name);
	if (ret)
		return ret;

	if (!strcmp(name, "alternative-a")) {
		pi->pairset[pairset_num].pinout = ALTERNATIVE_A;
	} else if (!strcmp(name, "alternative-b")) {
		pi->pairset[pairset_num].pinout = ALTERNATIVE_B;
	} else {
		pr_err("pse: wrong pairset-names value %s (%pOF)\n",
		       name, node);
		return -EINVAL;
	}

	pairset_np = of_parse_phandle(node, "pairsets", pairset_num);
	if (!pairset_np)
		return -ENODEV;

	pi->pairset[pairset_num].np = pairset_np;

	return 0;
}

/**
 * of_load_pse_pi_pairsets - load PSE PI pairsets pinout and polarity
 * @node: a pointer of the device node
 * @pi: a pointer of the PSE PI to fill
 * @npairsets: the number of pairsets (1 or 2) used by the PI
 *
 * Return: 0 on success and failure value on error
 */
static int of_load_pse_pi_pairsets(struct device_node *node,
				   struct pse_pi *pi,
				   int npairsets)
{
	int i, ret;

	ret = of_property_count_strings(node, "pairset-names");
	if (ret != npairsets) {
		pr_err("pse: amount of pairsets and pairset-names is not equal %d != %d (%pOF)\n",
		       npairsets, ret, node);
		return -EINVAL;
	}

	for (i = 0; i < npairsets; i++) {
		ret = of_load_single_pse_pi_pairset(node, pi, i);
		if (ret)
			goto out;
	}

	if (npairsets == 2 &&
	    pi->pairset[0].pinout == pi->pairset[1].pinout) {
		pr_err("pse: two PI pairsets can not have identical pinout (%pOF)",
		       node);
		ret = -EINVAL;
	}

out:
	/* If an error appears, release all the pairset device node kref */
	if (ret) {
		of_node_put(pi->pairset[0].np);
		pi->pairset[0].np = NULL;
		of_node_put(pi->pairset[1].np);
		pi->pairset[1].np = NULL;
	}

	return ret;
}

static void pse_release_pis(struct pse_controller_dev *pcdev)
{
	int i;

	for (i = 0; i < pcdev->nr_lines; i++) {
		of_node_put(pcdev->pi[i].pairset[0].np);
		of_node_put(pcdev->pi[i].pairset[1].np);
		of_node_put(pcdev->pi[i].np);
	}
	kfree(pcdev->pi);
}

static void devm_pse_release_pis(void *data)
{
	pse_release_pis(data);
}

/**
 * of_load_pse_pis - load all the PSE PIs
 * @pcdev: a pointer to the PSE controller device
 *
 * Return: 0 on success and failure value on error
 */
static int of_load_pse_pis(struct pse_controller_dev *pcdev)
{
	struct device_node *np = pcdev->dev->of_node;
	struct device_node *node, *pis;
	int ret;

	if (!np)
		return -ENODEV;

	pcdev->pi = kzalloc_objs(*pcdev->pi, pcdev->nr_lines);
	if (!pcdev->pi)
		return -ENOMEM;

	pis = of_get_child_by_name(np, "pse-pis");
	if (!pis) {
		/* no description of PSE PIs */
		pcdev->no_of_pse_pi = true;
		return 0;
	}

	for_each_child_of_node(pis, node) {
		struct pse_pi pi = {0};
		u32 id;

		if (!of_node_name_eq(node, "pse-pi"))
			continue;

		ret = of_property_read_u32(node, "reg", &id);
		if (ret) {
			dev_err(pcdev->dev,
				"can't get reg property for node '%pOF'",
				node);
			goto out;
		}

		if (id >= pcdev->nr_lines) {
			dev_err(pcdev->dev,
				"reg value (%u) is out of range (%u) (%pOF)\n",
				id, pcdev->nr_lines, node);
			ret = -EINVAL;
			goto out;
		}

		if (pcdev->pi[id].np) {
			dev_err(pcdev->dev,
				"other node with same reg value was already registered. %pOF : %pOF\n",
				pcdev->pi[id].np, node);
			ret = -EINVAL;
			goto out;
		}

		ret = of_count_phandle_with_args(node, "pairsets", NULL);
		/* npairsets is limited to value one or two */
		if (ret == 1 || ret == 2) {
			ret = of_load_pse_pi_pairsets(node, &pi, ret);
			if (ret)
				goto out;
		} else if (ret != -ENOENT) {
			dev_err(pcdev->dev,
				"error: wrong number of pairsets. Should be 1 or 2, got %d (%pOF)\n",
				ret, node);
			ret = -EINVAL;
			goto out;
		}

		of_node_get(node);
		pi.np = node;
		memcpy(&pcdev->pi[id], &pi, sizeof(pi));
	}

	of_node_put(pis);
	return 0;

out:
	pse_release_pis(pcdev);
	of_node_put(node);
	of_node_put(pis);
	return ret;
}

/**
 * pse_control_find_by_id - Find pse_control from an id
 * @pcdev: a pointer to the PSE
 * @id: index of the PSE control
 *
 * Must be called with pse_list_mutex held. No reference is taken: the
 * pointer is only valid until pse_list_mutex is released.
 *
 * Return: pse_control pointer or NULL.
 */
static struct pse_control *
pse_control_find_by_id(struct pse_controller_dev *pcdev, int id)
{
	struct pse_control *psec;

	lockdep_assert_held(&pse_list_mutex);

	list_for_each_entry(psec, &pcdev->pse_control_head, list) {
		if (psec->id == id)
			return psec;
	}
	return NULL;
}

/**
 * pse_control_get_netdev - Return netdev associated to a PSE control
 * @psec: PSE control pointer
 *
 * Must be called with rtnl and pse_list_mutex held.
 *
 * Return: netdev pointer, or NULL if no single PHY is attached
 */
static struct net_device *pse_control_get_netdev(struct pse_control *psec)
{
	ASSERT_RTNL();
	lockdep_assert_held(&pse_list_mutex);

	if (!psec || !psec->attached_phydev)
		return NULL;

	return psec->attached_phydev->attached_dev;
}

/**
 * pse_pi_is_hw_enabled - Is PI enabled at the hardware level
 * @pcdev: a pointer to the PSE controller device
 * @id: Index of the PI
 *
 * Return: 1 if the PI is enabled at the hardware level, 0 if not, and
 *	   a failure value on error
 */
static int pse_pi_is_hw_enabled(struct pse_controller_dev *pcdev, int id)
{
	struct pse_admin_state admin_state = {0};
	int ret;

	ret = pcdev->ops->pi_get_admin_state(pcdev, id, &admin_state);
	if (ret < 0)
		return ret;

	/* PI is well enabled at the hardware level */
	if (admin_state.podl_admin_state == ETHTOOL_PODL_PSE_ADMIN_STATE_ENABLED ||
	    admin_state.c33_admin_state == ETHTOOL_C33_PSE_ADMIN_STATE_ENABLED)
		return 1;

	return 0;
}

/**
 * pse_pi_is_admin_enable_pending - Check if PI is in admin enable pending state
 *				    which mean the power is not yet being
 *				    delivered
 * @pcdev: a pointer to the PSE controller device
 * @id: Index of the PI
 *
 * Detects if a PI is enabled in software with a PD detected, but the hardware
 * admin state hasn't been applied yet.
 *
 * This function is used in the power delivery and retry mechanisms to determine
 * which PIs need to have power delivery attempted again.
 *
 * Return: true if the PI has admin enable flag set in software but not yet
 *	   reflected in the hardware admin state, false otherwise.
 */
static bool
pse_pi_is_admin_enable_pending(struct pse_controller_dev *pcdev, int id)
{
	int ret;

	/* PI not enabled or nothing is plugged */
	if (!pcdev->pi[id].admin_state_enabled ||
	    !pcdev->pi[id].isr_pd_detected)
		return false;

	ret = pse_pi_is_hw_enabled(pcdev, id);
	/* PSE PI is already enabled at hardware level */
	if (ret == 1)
		return false;

	return true;
}

static int _pse_pi_delivery_power_sw_pw_ctrl(struct pse_controller_dev *pcdev,
					     int id,
					     struct netlink_ext_ack *extack);
static void pse_led_update(struct pse_controller_dev *pcdev, int id);

/**
 * pse_pw_d_retry_power_delivery - Retry power delivery for pending ports in a
 *				   PSE power domain
 * @pcdev: a pointer to the PSE controller device
 * @pw_d: a pointer to the PSE power domain
 *
 * Scans all ports in the specified power domain and attempts to enable power
 * delivery to any ports that have admin enable state set but don't yet have
 * hardware power enabled. Used when there are changes in connection status,
 * admin state, or priority that might allow previously unpowered ports to
 * receive power, especially in over-budget conditions.
 */
static void pse_pw_d_retry_power_delivery(struct pse_controller_dev *pcdev,
					  struct pse_power_domain *pw_d)
{
	int i, ret = 0;

	for (i = 0; i < pcdev->nr_lines; i++) {
		int prio_max = pcdev->nr_lines;
		struct netlink_ext_ack extack;

		if (pcdev->pi[i].pw_d != pw_d)
			continue;

		if (!pse_pi_is_admin_enable_pending(pcdev, i))
			continue;

		/* Do not try to enable PI with a lower prio (higher value)
		 * than one which already can't be enabled.
		 */
		if (pcdev->pi[i].prio > prio_max)
			continue;

		ret = _pse_pi_delivery_power_sw_pw_ctrl(pcdev, i, &extack);
		if (ret == -ERANGE)
			prio_max = pcdev->pi[i].prio;
		/* No event comes for this, so update the LEDs here */
		if (!ret)
			pse_led_update(pcdev, i);
	}
}

/**
 * pse_pw_d_is_sw_pw_control - Determine if power control is software managed
 * @pcdev: a pointer to the PSE controller device
 * @pw_d: a pointer to the PSE power domain
 *
 * This function determines whether the power control for a specific power
 * domain is managed by software in the event handler (IRQ or poll) rather
 * than directly by hardware.
 *
 * Software power control is active in the following cases:
 * - When the budget evaluation strategy is set to static
 * - When the budget evaluation strategy is disabled but the PSE controller
 *   has an interrupt handler that can report if a Powered Device is connected
 *
 * Return: true if the power control of the power domain is managed by software,
 *         false otherwise
 */
static bool pse_pw_d_is_sw_pw_control(struct pse_controller_dev *pcdev,
				      struct pse_power_domain *pw_d)
{
	if (!pw_d)
		return false;

	if (pw_d->budget_eval_strategy == PSE_BUDGET_EVAL_STRAT_STATIC)
		return true;
	if (pw_d->budget_eval_strategy == PSE_BUDGET_EVAL_STRAT_DISABLED &&
	    pcdev->ops->pi_enable && pcdev->irq)
		return true;

	return false;
}

static int pse_pi_is_enabled(struct regulator_dev *rdev)
{
	struct pse_controller_dev *pcdev = rdev_get_drvdata(rdev);
	int id, ret;

	id = rdev_get_id(rdev);
	mutex_lock(&pcdev->lock);
	if (pse_pw_d_is_sw_pw_control(pcdev, pcdev->pi[id].pw_d)) {
		ret = pcdev->pi[id].admin_state_enabled;
		goto out;
	}

	ret = pse_pi_is_hw_enabled(pcdev, id);

out:
	mutex_unlock(&pcdev->lock);

	return ret;
}

/**
 * pse_pi_deallocate_pw_budget - Deallocate power budget of the PI
 * @pi: a pointer to the PSE PI
 */
static void pse_pi_deallocate_pw_budget(struct pse_pi *pi)
{
	if (!pi->pw_d || !pi->pw_allocated_mW)
		return;

	regulator_free_power_budget(pi->rdev->supply, pi->pw_allocated_mW);
	pi->pw_allocated_mW = 0;
}

/**
 * _pse_pi_disable - Call disable operation. Assumes the PSE lock has been
 *		     acquired.
 * @pcdev: a pointer to the PSE
 * @id: index of the PSE control
 *
 * Return: 0 on success and failure value on error
 */
static int _pse_pi_disable(struct pse_controller_dev *pcdev, int id)
{
	const struct pse_controller_ops *ops = pcdev->ops;
	int ret;

	if (!ops->pi_disable)
		return -EOPNOTSUPP;

	ret = ops->pi_disable(pcdev, id);
	if (ret)
		return ret;

	pse_pi_deallocate_pw_budget(&pcdev->pi[id]);

	if (pse_pw_d_is_sw_pw_control(pcdev, pcdev->pi[id].pw_d))
		pse_pw_d_retry_power_delivery(pcdev, pcdev->pi[id].pw_d);

	return 0;
}

/**
 * pse_disable_pi_pol - Disable a PI on a power budget policy
 * @pcdev: a pointer to the PSE
 * @id: index of the PSE PI
 *
 * Return: 0 on success and failure value on error
 */
static int pse_disable_pi_pol(struct pse_controller_dev *pcdev, int id)
{
	unsigned long notifs = ETHTOOL_PSE_EVENT_OVER_BUDGET;
	struct pse_ntf ntf = {};
	int ret;

	dev_dbg(pcdev->dev, "Disabling PI %d to free power budget\n", id);

	ret = _pse_pi_disable(pcdev, id);
	if (ret)
		notifs |= ETHTOOL_PSE_EVENT_SW_PW_CONTROL_ERROR;
	pse_led_update(pcdev, id);

	ntf.notifs = notifs;
	ntf.id = id;
	kfifo_in_spinlocked(&pcdev->ntf_fifo, &ntf, 1, &pcdev->ntf_fifo_lock);
	schedule_work(&pcdev->ntf_work);

	return ret;
}

/**
 * pse_disable_pi_prio - Disable all PIs of a given priority inside a PSE
 *			 power domain
 * @pcdev: a pointer to the PSE
 * @pw_d: a pointer to the PSE power domain
 * @prio: priority
 *
 * Return: 0 on success and failure value on error
 */
static int pse_disable_pi_prio(struct pse_controller_dev *pcdev,
			       struct pse_power_domain *pw_d,
			       int prio)
{
	int i;

	for (i = 0; i < pcdev->nr_lines; i++) {
		int ret;

		if (pcdev->pi[i].prio != prio ||
		    pcdev->pi[i].pw_d != pw_d ||
		    pse_pi_is_hw_enabled(pcdev, i) <= 0)
			continue;

		ret = pse_disable_pi_pol(pcdev, i);
		if (ret)
			return ret;
	}

	return 0;
}

/**
 * pse_pi_allocate_pw_budget_static_prio - Allocate power budget for the PI
 *					   when the budget eval strategy is
 *					   static
 * @pcdev: a pointer to the PSE
 * @id: index of the PSE control
 * @pw_req: power requested in mW
 * @extack: extack for error reporting
 *
 * Allocates power using static budget evaluation strategy, where allocation
 * is based on PD classification. When insufficient budget is available,
 * lower-priority ports (higher priority numbers) are turned off first.
 *
 * Return: 0 on success and failure value on error
 */
static int
pse_pi_allocate_pw_budget_static_prio(struct pse_controller_dev *pcdev, int id,
				      int pw_req, struct netlink_ext_ack *extack)
{
	struct pse_pi *pi = &pcdev->pi[id];
	int ret, _prio;

	_prio = pcdev->nr_lines;
	while (regulator_request_power_budget(pi->rdev->supply, pw_req) ==
	       -ERANGE) {
		if (_prio <= pi->prio) {
			NL_SET_ERR_MSG_FMT(extack,
					   "PI %d: not enough power budget available",
					   id);
			return -ERANGE;
		}

		ret = pse_disable_pi_prio(pcdev, pi->pw_d, _prio);
		if (ret < 0)
			return ret;

		_prio--;
	}

	pi->pw_allocated_mW = pw_req;
	return 0;
}

/**
 * pse_pi_allocate_pw_budget - Allocate power budget for the PI
 * @pcdev: a pointer to the PSE
 * @id: index of the PSE control
 * @pw_req: power requested in mW
 * @extack: extack for error reporting
 *
 * Return: 0 on success and failure value on error
 */
static int pse_pi_allocate_pw_budget(struct pse_controller_dev *pcdev, int id,
				     int pw_req, struct netlink_ext_ack *extack)
{
	struct pse_pi *pi = &pcdev->pi[id];

	if (!pi->pw_d)
		return 0;

	/* PSE_BUDGET_EVAL_STRAT_STATIC */
	if (pi->pw_d->budget_eval_strategy == PSE_BUDGET_EVAL_STRAT_STATIC)
		return pse_pi_allocate_pw_budget_static_prio(pcdev, id, pw_req,
							     extack);

	return 0;
}

/**
 * _pse_pi_delivery_power_sw_pw_ctrl - Enable PSE PI in case of software power
 *				       control. Assumes the PSE lock has been
 *				       acquired.
 * @pcdev: a pointer to the PSE
 * @id: index of the PSE control
 * @extack: extack for error reporting
 *
 * Return: 0 on success and failure value on error
 */
static int _pse_pi_delivery_power_sw_pw_ctrl(struct pse_controller_dev *pcdev,
					     int id,
					     struct netlink_ext_ack *extack)
{
	const struct pse_controller_ops *ops = pcdev->ops;
	struct pse_pi *pi = &pcdev->pi[id];
	int ret, pw_req;

	/* The event handler, a priority change and the retry after a
	 * disable all power a PI through here, so stop them here once
	 * unregistering has started.
	 */
	if (pcdev->unregistering)
		return -ENODEV;

	if (!ops->pi_get_pw_req) {
		/* No power allocation management */
		ret = ops->pi_enable(pcdev, id);
		if (ret)
			NL_SET_ERR_MSG_FMT(extack,
					   "PI %d: enable error %d",
					   id, ret);
		return ret;
	}

	ret = ops->pi_get_pw_req(pcdev, id);
	if (ret < 0)
		return ret;

	pw_req = ret;

	/* Compare requested power with port power limit and use the lowest
	 * one.
	 */
	if (ops->pi_get_pw_limit) {
		ret = ops->pi_get_pw_limit(pcdev, id);
		if (ret < 0)
			return ret;

		if (ret < pw_req)
			pw_req = ret;
	}

	ret = pse_pi_allocate_pw_budget(pcdev, id, pw_req, extack);
	if (ret)
		return ret;

	ret = ops->pi_enable(pcdev, id);
	if (ret) {
		pse_pi_deallocate_pw_budget(pi);
		NL_SET_ERR_MSG_FMT(extack,
				   "PI %d: enable error %d",
				   id, ret);
		return ret;
	}

	return 0;
}

/**
 * struct pse_pi_led_triggers - LED triggers of a PSE PI
 *
 * @delivering: LED trigger for the power delivering state
 * @enabled: LED trigger for the admin enabled state
 * @pcdev: the PSE controller of the PI
 * @id: PI index
 * @nr_delivering: number of LEDs bound to @delivering
 * @nr_enabled: number of LEDs bound to @enabled
 * @last_delivering: last delivering state, for change detection
 * @last_enabled: last enabled state, for change detection
 *
 * The counters and the last states are changed under pcdev->lock.
 */
struct pse_pi_led_triggers {
	struct led_trigger delivering;
	struct led_trigger enabled;
	struct pse_controller_dev *pcdev;
	int id;
	unsigned int nr_delivering;
	unsigned int nr_enabled;
	bool last_delivering;
	bool last_enabled;
};

#if IS_ENABLED(CONFIG_PSE_LED_TRIGGERS)
/**
 * pse_pi_get_states - Read the delivering and enabled state of a PI
 * @pcdev: PSE controller device
 * @id: PI index
 * @delivering: out, true if the PI delivers power. NULL to not read it.
 * @enabled: out, true if the PI is admin enabled, as ethtool reports it.
 *	     NULL to not read it.
 *
 * Reading a state can be slow, so read only the ones asked for.
 *
 * Return: 0 on success, negative errno on failure.
 */
static int pse_pi_get_states(struct pse_controller_dev *pcdev, int id,
			     bool *delivering, bool *enabled)
{
	struct pse_admin_state admin_state = {};
	struct pse_pw_status pw_status = {};
	int ret;

	lockdep_assert_held(&pcdev->lock);

	if (delivering) {
		ret = pcdev->ops->pi_get_pw_status(pcdev, id, &pw_status);
		if (ret)
			return ret;

		*delivering = pw_status.c33_pw_status ==
			      ETHTOOL_C33_PSE_PW_D_STATUS_DELIVERING ||
			      pw_status.podl_pw_status ==
			      ETHTOOL_PODL_PSE_PW_D_STATUS_DELIVERING;
	}

	if (!enabled)
		return 0;

	/* Under software power control, the hardware is off until a PD
	 * is detected, so use the admin state the core keeps.
	 */
	if (pse_pw_d_is_sw_pw_control(pcdev, pcdev->pi[id].pw_d)) {
		*enabled = pcdev->pi[id].admin_state_enabled;
		return 0;
	}

	ret = pcdev->ops->pi_get_admin_state(pcdev, id, &admin_state);
	if (ret)
		return ret;

	*enabled = admin_state.c33_admin_state ==
		   ETHTOOL_C33_PSE_ADMIN_STATE_ENABLED ||
		   admin_state.podl_admin_state ==
		   ETHTOOL_PODL_PSE_ADMIN_STATE_ENABLED;

	return 0;
}

/* Fire @trig if @state changed */
static void pse_led_set(struct led_trigger *trig, bool *last, bool state)
{
	if (*last == state)
		return;

	*last = state;
	led_trigger_event(trig, state ? LED_FULL : LED_OFF);
}

/**
 * pse_led_update - Update the LED triggers of a PI
 * @pcdev: PSE controller device
 * @id: PI index
 *
 * Reads the state of each trigger that has an LED bound, and fires the
 * trigger if the state changed. Each state is read on its own, so one
 * failed read does not stop the other trigger. pse_led_activate() reads
 * the state when an LED is bound.
 */
static void pse_led_update(struct pse_controller_dev *pcdev, int id)
{
	struct pse_pi_led_triggers *trigs = pcdev->pi[id].led_trigs;
	bool state;

	lockdep_assert_held(&pcdev->lock);

	/* No triggers for a PI that is not described */
	if (!trigs)
		return;

	if (trigs->nr_delivering &&
	    !pse_pi_get_states(pcdev, id, &state, NULL))
		pse_led_set(&trigs->delivering, &trigs->last_delivering,
			    state);

	if (trigs->nr_enabled &&
	    !pse_pi_get_states(pcdev, id, NULL, &state))
		pse_led_set(&trigs->enabled, &trigs->last_enabled, state);
}

/* An LED was just bound to @trig. Show its state now, pse_led_update()
 * skipped it while no LED was bound. Read only this state, as reads can
 * be slow. For "delivering", also start the refresh.
 */
static void pse_led_activate(struct pse_pi_led_triggers *trigs,
			     struct led_trigger *trig, unsigned int *nr,
			     bool *last, struct led_classdev *led_cdev)
{
	struct pse_controller_dev *pcdev = trigs->pcdev;
	bool is_delivering = trig == &trigs->delivering;
	bool state = false;
	int ret;

	mutex_lock(&pcdev->lock);
	(*nr)++;
	ret = pse_pi_get_states(pcdev, trigs->id,
				is_delivering ? &state : NULL,
				is_delivering ? NULL : &state);
	/* The last state is old if no other LED was bound */
	if (ret && *nr == 1)
		*last = false;
	if (!ret && *last != state) {
		*last = state;
		led_trigger_event(trig, state ? LED_FULL : LED_OFF);
	} else {
		led_set_brightness(led_cdev, *last ? LED_FULL : LED_OFF);
	}
	if (is_delivering && !pcdev->unregistering)
		queue_delayed_work(system_freezable_power_efficient_wq,
				   &pcdev->led_work,
				   msecs_to_jiffies(PSE_LED_REFRESH_MS));
	mutex_unlock(&pcdev->lock);
}

/* Most drivers report no event when the power of a PI comes on. So while
 * an LED uses "delivering", read it again every second. Take the lock per
 * PI, as reads can be slow.
 */
static void pse_led_refresh_worker(struct work_struct *work)
{
	struct pse_controller_dev *pcdev =
		container_of(work, struct pse_controller_dev, led_work.work);
	unsigned long start = jiffies;
	bool bound = false;
	int i;

	for (i = 0; i < pcdev->nr_lines; i++) {
		struct pse_pi_led_triggers *trigs;
		bool delivering;

		mutex_lock(&pcdev->lock);
		trigs = pcdev->pi[i].led_trigs;
		if (trigs && trigs->nr_delivering && !pcdev->unregistering) {
			bound = true;
			if (!pse_pi_get_states(pcdev, i, &delivering, NULL))
				pse_led_set(&trigs->delivering,
					    &trigs->last_delivering,
					    delivering);
		}
		mutex_unlock(&pcdev->lock);
	}

	/* Stop when no LED uses "delivering". Binding one starts it again. */
	if (!bound)
		return;

	/* Wait at least as long as this round took. So on a slow
	 * controller with many PIs, at most half of the time goes to the
	 * LEDs.
	 */
	queue_delayed_work(system_freezable_power_efficient_wq,
			   &pcdev->led_work,
			   max(msecs_to_jiffies(PSE_LED_REFRESH_MS),
			       jiffies - start));
}

static int pse_led_delivering_activate(struct led_classdev *led_cdev)
{
	struct pse_pi_led_triggers *trigs =
		container_of(led_cdev->trigger, struct pse_pi_led_triggers,
			     delivering);

	pse_led_activate(trigs, &trigs->delivering, &trigs->nr_delivering,
			 &trigs->last_delivering, led_cdev);
	return 0;
}

static void pse_led_delivering_deactivate(struct led_classdev *led_cdev)
{
	struct pse_pi_led_triggers *trigs =
		container_of(led_cdev->trigger, struct pse_pi_led_triggers,
			     delivering);

	mutex_lock(&trigs->pcdev->lock);
	trigs->nr_delivering--;
	mutex_unlock(&trigs->pcdev->lock);
}

static int pse_led_enabled_activate(struct led_classdev *led_cdev)
{
	struct pse_pi_led_triggers *trigs =
		container_of(led_cdev->trigger, struct pse_pi_led_triggers,
			     enabled);

	pse_led_activate(trigs, &trigs->enabled, &trigs->nr_enabled,
			 &trigs->last_enabled, led_cdev);
	return 0;
}

static void pse_led_enabled_deactivate(struct led_classdev *led_cdev)
{
	struct pse_pi_led_triggers *trigs =
		container_of(led_cdev->trigger, struct pse_pi_led_triggers,
			     enabled);

	mutex_lock(&trigs->pcdev->lock);
	trigs->nr_enabled--;
	mutex_unlock(&trigs->pcdev->lock);
}

static int pse_led_trigger_register(struct device *dev,
				    struct led_trigger *trig, int id,
				    const char *state,
				    int (*activate)(struct led_classdev *),
				    void (*deactivate)(struct led_classdev *))
{
	trig->name = devm_kasprintf(dev, GFP_KERNEL, "pse-%s:pi%d:%s",
				    dev_name(dev), id, state);
	if (!trig->name)
		return -ENOMEM;
	trig->activate = activate;
	trig->deactivate = deactivate;

	return devm_led_trigger_register(dev, trig);
}

static int pse_led_pi_triggers_register(struct pse_controller_dev *pcdev,
					int id)
{
	struct pse_pi_led_triggers *trigs;
	struct device *dev = pcdev->dev;
	int ret;

	trigs = devm_kzalloc(dev, sizeof(*trigs), GFP_KERNEL);
	if (!trigs)
		return -ENOMEM;

	trigs->pcdev = pcdev;
	trigs->id = id;
	/* Set it before registering, so "delivering" still works if
	 * "enabled" fails. Take the lock, the refresh may already run.
	 */
	mutex_lock(&pcdev->lock);
	pcdev->pi[id].led_trigs = trigs;
	mutex_unlock(&pcdev->lock);

	ret = pse_led_trigger_register(dev, &trigs->delivering, id,
				       "delivering",
				       pse_led_delivering_activate,
				       pse_led_delivering_deactivate);
	if (ret)
		return ret;

	return pse_led_trigger_register(dev, &trigs->enabled, id,
					"enabled",
					pse_led_enabled_activate,
					pse_led_enabled_deactivate);
}

static void pse_led_triggers_register(struct pse_controller_dev *pcdev)
{
	int i, ret;

	for (i = 0; i < pcdev->nr_lines; i++) {
		/* Skip PIs not described in device tree */
		if (!pcdev->no_of_pse_pi && !pcdev->pi[i].np)
			continue;

		ret = pse_led_pi_triggers_register(pcdev, i);
		/* LEDs are optional and must not stop PoE */
		if (ret)
			dev_warn(pcdev->dev,
				 "PI %d: LED triggers failed: %pe\n", i,
				 ERR_PTR(ret));
	}
}

/* Software power control has just started for some PIs. Their "enabled"
 * LED must now show the admin state that the core keeps.
 */
static void pse_led_sync_sw_pw_control(struct pse_controller_dev *pcdev)
{
	int i;

	/* Not registered yet, so no LED is bound */
	if (!pcdev->pi)
		return;

	for (i = 0; i < pcdev->nr_lines; i++) {
		mutex_lock(&pcdev->lock);
		if (pse_pw_d_is_sw_pw_control(pcdev, pcdev->pi[i].pw_d))
			pse_led_update(pcdev, i);
		mutex_unlock(&pcdev->lock);
	}
}
#else
static void pse_led_update(struct pse_controller_dev *pcdev, int id) {}
static void pse_led_refresh_worker(struct work_struct *work) {}
static void pse_led_triggers_register(struct pse_controller_dev *pcdev) {}
static void pse_led_sync_sw_pw_control(struct pse_controller_dev *pcdev) {}
#endif /* CONFIG_PSE_LED_TRIGGERS */

static int pse_pi_enable(struct regulator_dev *rdev)
{
	struct pse_controller_dev *pcdev = rdev_get_drvdata(rdev);
	const struct pse_controller_ops *ops;
	int id, ret = 0;

	ops = pcdev->ops;
	if (!ops->pi_enable)
		return -EOPNOTSUPP;

	id = rdev_get_id(rdev);
	mutex_lock(&pcdev->lock);
	if (pcdev->unregistering) {
		mutex_unlock(&pcdev->lock);
		return -ENODEV;
	}

	if (pse_pw_d_is_sw_pw_control(pcdev, pcdev->pi[id].pw_d)) {
		/* Manage enabled status by software.
		 * Real enable process will happen if a port is connected.
		 */
		if (pcdev->pi[id].isr_pd_detected) {
			struct netlink_ext_ack extack;

			ret = _pse_pi_delivery_power_sw_pw_ctrl(pcdev, id, &extack);
		}
		if (!ret || ret == -ERANGE) {
			pcdev->pi[id].admin_state_enabled = 1;
			ret = 0;
		}
		pse_led_update(pcdev, id);
		mutex_unlock(&pcdev->lock);
		return ret;
	}

	ret = ops->pi_enable(pcdev, id);
	if (!ret)
		pcdev->pi[id].admin_state_enabled = 1;
	pse_led_update(pcdev, id);
	mutex_unlock(&pcdev->lock);

	return ret;
}

static int pse_pi_disable(struct regulator_dev *rdev)
{
	struct pse_controller_dev *pcdev = rdev_get_drvdata(rdev);
	struct pse_pi *pi;
	int id, ret;

	id = rdev_get_id(rdev);
	pi = &pcdev->pi[id];
	mutex_lock(&pcdev->lock);
	ret = _pse_pi_disable(pcdev, id);
	if (!ret)
		pi->admin_state_enabled = 0;
	pse_led_update(pcdev, id);

	mutex_unlock(&pcdev->lock);
	return 0;
}

static int _pse_pi_get_voltage(struct regulator_dev *rdev)
{
	struct pse_controller_dev *pcdev = rdev_get_drvdata(rdev);
	const struct pse_controller_ops *ops;
	int id;

	ops = pcdev->ops;
	if (!ops->pi_get_voltage)
		return -EOPNOTSUPP;

	id = rdev_get_id(rdev);
	return ops->pi_get_voltage(pcdev, id);
}

static int pse_pi_get_voltage(struct regulator_dev *rdev)
{
	struct pse_controller_dev *pcdev = rdev_get_drvdata(rdev);
	int ret;

	mutex_lock(&pcdev->lock);
	ret = _pse_pi_get_voltage(rdev);
	mutex_unlock(&pcdev->lock);

	return ret;
}

static int pse_pi_get_current_limit(struct regulator_dev *rdev)
{
	struct pse_controller_dev *pcdev = rdev_get_drvdata(rdev);
	const struct pse_controller_ops *ops;
	int id, mW, ret;

	ops = pcdev->ops;
	id = rdev_get_id(rdev);
	if (!ops->pi_get_pw_limit || !ops->pi_get_voltage)
		return -EOPNOTSUPP;

	mutex_lock(&pcdev->lock);
	ret = ops->pi_get_pw_limit(pcdev, id);
	if (ret < 0)
		goto out;
	mW = ret;

	ret = _pse_pi_get_voltage(rdev);
	if (!ret) {
		dev_err(pcdev->dev, "Voltage null\n");
		ret = -ERANGE;
		goto out;
	}
	if (ret < 0)
		goto out;

	ret = pse_to_uA(mW, ret);

out:
	mutex_unlock(&pcdev->lock);
	return ret;
}

static int pse_pi_set_current_limit(struct regulator_dev *rdev, int min_uA,
				    int max_uA)
{
	struct pse_controller_dev *pcdev = rdev_get_drvdata(rdev);
	const struct pse_controller_ops *ops;
	int id, ret;

	ops = pcdev->ops;
	if (!ops->pi_set_pw_limit || !ops->pi_get_voltage)
		return -EOPNOTSUPP;

	if (max_uA > MAX_PI_CURRENT)
		return -ERANGE;

	id = rdev_get_id(rdev);
	mutex_lock(&pcdev->lock);
	ret = _pse_pi_get_voltage(rdev);
	if (!ret) {
		dev_err(pcdev->dev, "Voltage null\n");
		ret = -ERANGE;
		goto out;
	}
	if (ret < 0)
		goto out;

	ret = ops->pi_set_pw_limit(pcdev, id, pse_to_mW(max_uA, ret));
out:
	mutex_unlock(&pcdev->lock);

	return ret;
}

static const struct regulator_ops pse_pi_ops = {
	.is_enabled = pse_pi_is_enabled,
	.enable = pse_pi_enable,
	.disable = pse_pi_disable,
	.get_voltage = pse_pi_get_voltage,
	.get_current_limit = pse_pi_get_current_limit,
	.set_current_limit = pse_pi_set_current_limit,
};

static int
devm_pse_pi_regulator_register(struct pse_controller_dev *pcdev,
			       char *name, int id)
{
	struct regulator_init_data *rinit_data;
	struct regulator_config rconfig = {0};
	struct regulator_desc *rdesc;
	struct regulator_dev *rdev;

	rinit_data = devm_kzalloc_obj(pcdev->dev, *rinit_data);
	if (!rinit_data)
		return -ENOMEM;

	rdesc = devm_kzalloc_obj(pcdev->dev, *rdesc);
	if (!rdesc)
		return -ENOMEM;

	/* Regulator descriptor id have to be the same as its associated
	 * PSE PI id for the well functioning of the PSE controls.
	 */
	rdesc->id = id;
	rdesc->name = name;
	rdesc->type = REGULATOR_VOLTAGE;
	rdesc->ops = &pse_pi_ops;
	rdesc->owner = pcdev->owner;

	rinit_data->constraints.valid_ops_mask = REGULATOR_CHANGE_STATUS;

	if (pcdev->ops->pi_set_pw_limit)
		rinit_data->constraints.valid_ops_mask |=
			REGULATOR_CHANGE_CURRENT;

	rinit_data->supply_regulator = "vpwr";

	rconfig.dev = pcdev->dev;
	rconfig.driver_data = pcdev;
	rconfig.init_data = rinit_data;
	rconfig.of_node = pcdev->pi[id].np;

	rdev = devm_regulator_register(pcdev->dev, rdesc, &rconfig);
	if (IS_ERR(rdev)) {
		dev_err_probe(pcdev->dev, PTR_ERR(rdev),
			      "Failed to register regulator\n");
		return PTR_ERR(rdev);
	}

	pcdev->pi[id].rdev = rdev;

	return 0;
}

/* Release for a put made with pse_pw_d_mutex already held. */
static void pse_pw_d_release(struct kref *kref)
{
	struct pse_power_domain *pw_d = container_of(kref,
						     struct pse_power_domain,
						     refcnt);

	lockdep_assert_held(&pse_pw_d_mutex);
	xa_erase(&pse_pw_d_map, pw_d->id);
	kfree(pw_d);
}

/* Set pi[id].pw_d under pcdev->lock. The PI regulator ops and the LED
 * triggers can already run and read it under this lock.
 */
static void pse_pi_set_pw_d(struct pse_controller_dev *pcdev, int id,
			    struct pse_power_domain *pw_d)
{
	mutex_lock(&pcdev->lock);
	pcdev->pi[id].pw_d = pw_d;
	mutex_unlock(&pcdev->lock);
}

/* Clear pi[id].pw_d before the domain's reference is dropped. The PI
 * regulator ops and the event handler hold pcdev->lock while they use it.
 */
static struct pse_power_domain *
pse_pi_take_pw_d(struct pse_controller_dev *pcdev, int id)
{
	struct pse_power_domain *pw_d;

	mutex_lock(&pcdev->lock);
	pw_d = pcdev->pi[id].pw_d;
	pcdev->pi[id].pw_d = NULL;
	mutex_unlock(&pcdev->lock);

	return pw_d;
}

/* Drop @pi from @pw_d, with pse_pw_d_mutex held */
static void pse_pw_d_leave(struct pse_power_domain *pw_d, struct pse_pi *pi)
{
	lockdep_assert_held(&pse_pw_d_mutex);
	list_del(&pi->pw_d_node);
	kref_put(&pw_d->refcnt, pse_pw_d_release);
}

/**
 * pse_flush_pw_ds - flush all PSE power domains of a PSE
 * @pcdev: a pointer to the initialized PSE controller device
 */
static void pse_flush_pw_ds(struct pse_controller_dev *pcdev)
{
	struct pse_power_domain *pw_d;
	int i;

	mutex_lock(&pse_pw_d_mutex);
	for (i = 0; i < pcdev->nr_lines; i++) {
		pw_d = pse_pi_take_pw_d(pcdev, i);
		if (pw_d)
			pse_pw_d_leave(pw_d, &pcdev->pi[i]);
	}
	mutex_unlock(&pse_pw_d_mutex);
}

/**
 * pse_alloc_pw_d - allocate a new PSE power domain
 *
 * A power domain is shared by every controller whose PIs sit on the same
 * supply, so it must not be tied to the lifetime of the controller that
 * happened to create it. It is freed by pse_pw_d_release() on the last
 * kref_put().
 *
 * Return: Pointer to the newly allocated PSE power domain or error pointers
 */
static struct pse_power_domain *pse_alloc_pw_d(void)
{
	struct pse_power_domain *pw_d;
	int index, ret;

	pw_d = kzalloc_obj(*pw_d);
	if (!pw_d)
		return ERR_PTR(-ENOMEM);

	ret = xa_alloc(&pse_pw_d_map, &index, pw_d, XA_LIMIT(1, PSE_PW_D_LIMIT),
		       GFP_KERNEL);
	if (ret) {
		kfree(pw_d);
		return ERR_PTR(ret);
	}

	kref_init(&pw_d->refcnt);
	pw_d->id = index;
	return pw_d;
}

/**
 * pse_register_pw_ds - register the PSE power domains for a PSE
 * @pcdev: a pointer to the PSE controller device
 *
 * Return: 0 on success and failure value on error
 */
static int pse_register_pw_ds(struct pse_controller_dev *pcdev)
{
	int i, ret = 0;

	mutex_lock(&pse_pw_d_mutex);
	for (i = 0; i < pcdev->nr_lines; i++) {
		struct regulator_dev *rdev = pcdev->pi[i].rdev;
		struct pse_power_domain *pw_d;
		bool present = false;
		unsigned long index;

		/* No regulator or regulator parent supply registered.
		 * We need a regulator parent to register a PSE power domain
		 */
		if (!rdev || !rdev->supply)
			continue;

		xa_for_each(&pse_pw_d_map, index, pw_d) {
			struct pse_pi *pi = list_first_entry(&pw_d->pis,
							     struct pse_pi,
							     pw_d_node);

			/* Power supply already registered as a PSE power
			 * domain.
			 */
			if (regulator_is_equal(pi->rdev->supply,
					       rdev->supply)) {
				present = true;
				pse_pi_set_pw_d(pcdev, i, pw_d);
				break;
			}
		}
		if (present) {
			kref_get(&pw_d->refcnt);
			list_add_tail(&pcdev->pi[i].pw_d_node, &pw_d->pis);
			continue;
		}

		pw_d = pse_alloc_pw_d();
		if (IS_ERR(pw_d)) {
			ret = PTR_ERR(pw_d);
			goto out;
		}

		if (pcdev->supp_budget_eval_strategies)
			pw_d->budget_eval_strategy = pcdev->supp_budget_eval_strategies;
		else
			pw_d->budget_eval_strategy = PSE_BUDGET_EVAL_STRAT_DISABLED;
		kref_init(&pw_d->refcnt);
		INIT_LIST_HEAD(&pw_d->pis);
		list_add_tail(&pcdev->pi[i].pw_d_node, &pw_d->pis);
		pse_pi_set_pw_d(pcdev, i, pw_d);
	}

out:
	/* Undo this call's domains before another controller can find them */
	while (ret && i--) {
		struct pse_power_domain *pw_d = pse_pi_take_pw_d(pcdev, i);

		if (pw_d)
			pse_pw_d_leave(pw_d, &pcdev->pi[i]);
	}
	mutex_unlock(&pse_pw_d_mutex);
	return ret;
}

/**
 * pse_send_ntf_worker - Worker to send PSE notifications
 * @work: work object
 *
 * Manage and send PSE netlink notifications using a workqueue to avoid
 * deadlock between pcdev_lock and pse_list_mutex.
 */
static void pse_send_ntf_worker(struct work_struct *work)
{
	struct pse_controller_dev *pcdev;
	struct pse_ntf ntf;

	pcdev = container_of(work, struct pse_controller_dev, ntf_work);

	while (kfifo_out(&pcdev->ntf_fifo, &ntf, 1)) {
		struct net_device *netdev;
		struct pse_control *psec;

		/* pse_control_put() frees the pse_control under
		 * pse_list_mutex before its PHY is freed, so the mutex
		 * keeps attached_phydev valid.
		 */
		rtnl_lock();
		mutex_lock(&pse_list_mutex);
		psec = pse_control_find_by_id(pcdev, ntf.id);
		netdev = pse_control_get_netdev(psec);
		if (netdev)
			ethnl_pse_send_ntf(netdev, ntf.notifs);
		mutex_unlock(&pse_list_mutex);
		rtnl_unlock();
	}
}

/**
 * pse_controller_register - register a PSE controller device
 * @pcdev: a pointer to the initialized PSE controller device
 *
 * Return: 0 on success and failure value on error
 */
int pse_controller_register(struct pse_controller_dev *pcdev)
{
	size_t reg_name_len;
	int ret, i;

	mutex_init(&pcdev->lock);
	INIT_LIST_HEAD(&pcdev->pse_control_head);
	spin_lock_init(&pcdev->ntf_fifo_lock);

	if (!pcdev->nr_lines)
		pcdev->nr_lines = 1;

	/* kfifo_alloc() rejects a size that rounds up to less than 2 */
	ret = kfifo_alloc(&pcdev->ntf_fifo, max(pcdev->nr_lines, 2U),
			  GFP_KERNEL);
	if (ret) {
		dev_err(pcdev->dev, "failed to allocate kfifo notifications\n");
		return ret;
	}
	INIT_WORK(&pcdev->ntf_work, pse_send_ntf_worker);
	INIT_DELAYED_WORK(&pcdev->led_work, pse_led_refresh_worker);

	if (!pcdev->ops->pi_get_admin_state ||
	    !pcdev->ops->pi_get_pw_status) {
		dev_err(pcdev->dev,
			"Mandatory status report callbacks are missing");
		ret = -EINVAL;
		goto free_kfifo;
	}

	if (pcdev->poll) {
		struct pse_poll *poll = pcdev->poll;

		poll->notifs = devm_kzalloc_objs(pcdev->dev, *poll->notifs,
						 pcdev->nr_lines);
		poll->notifs_mask = devm_bitmap_zalloc(pcdev->dev,
						       pcdev->nr_lines,
						       GFP_KERNEL);
		if (!poll->notifs || !poll->notifs_mask) {
			ret = -ENOMEM;
			goto free_kfifo;
		}
	}

	ret = of_load_pse_pis(pcdev);
	if (ret)
		goto free_kfifo;

	/* The PI regulator ops use pcdev->pi until devres unregisters the
	 * regulators, so free it from devres too, after them.
	 */
	ret = devm_add_action_or_reset(pcdev->dev, devm_pse_release_pis, pcdev);
	if (ret)
		goto free_kfifo;

	if (pcdev->ops->setup_pi_matrix) {
		ret = pcdev->ops->setup_pi_matrix(pcdev);
		if (ret)
			goto free_kfifo;
	}

	/* Register the LED triggers before the regulators: the regulator
	 * ops update the LEDs, so devres must remove the triggers after
	 * the regulators.
	 */
	pse_led_triggers_register(pcdev);

	/* Each regulator name len is pcdev dev name + 7 char +
	 * int max digit number (10) + 1
	 */
	reg_name_len = strlen(dev_name(pcdev->dev)) + 18;

	/* Register PI regulators */
	for (i = 0; i < pcdev->nr_lines; i++) {
		char *reg_name;

		/* Do not register regulator for PIs not described */
		if (!pcdev->no_of_pse_pi && !pcdev->pi[i].np)
			continue;

		reg_name = devm_kzalloc(pcdev->dev, reg_name_len, GFP_KERNEL);
		if (!reg_name) {
			ret = -ENOMEM;
			goto free_kfifo;
		}

		snprintf(reg_name, reg_name_len, "pse-%s_pi%d",
			 dev_name(pcdev->dev), i);

		ret = devm_pse_pi_regulator_register(pcdev, reg_name, i);
		if (ret)
			goto free_kfifo;
	}

	ret = pse_register_pw_ds(pcdev);
	if (ret)
		goto free_kfifo;

	/* LEDs bound so far did not know the power domains yet */
	pse_led_sync_sw_pw_control(pcdev);

	mutex_lock(&pse_list_mutex);
	list_add(&pcdev->list, &pse_controller_list);
	mutex_unlock(&pse_list_mutex);

	if (pcdev->poll)
		queue_delayed_work(system_freezable_power_efficient_wq,
				   &pcdev->poll->work,
				   msecs_to_jiffies(PSE_POLL_INTERVAL_MS));

	return 0;

free_kfifo:
	/* An LED may be bound already and has started the refresh */
	mutex_lock(&pcdev->lock);
	pcdev->unregistering = true;
	mutex_unlock(&pcdev->lock);
	cancel_delayed_work_sync(&pcdev->led_work);
	cancel_work_sync(&pcdev->ntf_work);
	kfifo_free(&pcdev->ntf_fifo);
	return ret;
}
EXPORT_SYMBOL_GPL(pse_controller_register);

/**
 * pse_controller_unregister - unregister a PSE controller device
 * @pcdev: a pointer to the PSE controller device
 */
void pse_controller_unregister(struct pse_controller_dev *pcdev)
{
	/* From now on the PSE core must not power a PI, so nothing queues
	 * a new notification once the worker is drained below.
	 */
	mutex_lock(&pcdev->lock);
	pcdev->unregistering = true;
	mutex_unlock(&pcdev->lock);

	/* Stop all event handling first, it uses what is freed below */
	if (pcdev->irq)
		disable_irq(pcdev->irq);
	if (pcdev->poll)
		cancel_delayed_work_sync(&pcdev->poll->work);
	cancel_delayed_work_sync(&pcdev->led_work);
	/* Unlink before the PI array is freed: of_pse_control_get() walks
	 * the list and reads pcdev->pi[].
	 */
	mutex_lock(&pse_list_mutex);
	list_del(&pcdev->list);
	mutex_unlock(&pse_list_mutex);
	cancel_work_sync(&pcdev->ntf_work);
	pse_flush_pw_ds(pcdev);
	kfifo_free(&pcdev->ntf_fifo);
}
EXPORT_SYMBOL_GPL(pse_controller_unregister);

static void devm_pse_controller_release(struct device *dev, void *res)
{
	pse_controller_unregister(*(struct pse_controller_dev **)res);
}

/**
 * devm_pse_controller_register - resource managed pse_controller_register()
 * @dev: device that is registering this PSE controller
 * @pcdev: a pointer to the initialized PSE controller device
 *
 * Managed pse_controller_register(). For PSE controllers registered by
 * this function, pse_controller_unregister() is automatically called on
 * driver detach. See pse_controller_register() for more information.
 *
 * Return: 0 on success and failure value on error
 */
int devm_pse_controller_register(struct device *dev,
				 struct pse_controller_dev *pcdev)
{
	struct pse_controller_dev **pcdevp;
	int ret;

	pcdevp = devres_alloc(devm_pse_controller_release, sizeof(*pcdevp),
			      GFP_KERNEL);
	if (!pcdevp)
		return -ENOMEM;

	ret = pse_controller_register(pcdev);
	if (ret) {
		devres_free(pcdevp);
		return ret;
	}

	*pcdevp = pcdev;
	devres_add(dev, pcdevp);

	return 0;
}
EXPORT_SYMBOL_GPL(devm_pse_controller_register);

struct pse_irq {
	struct pse_controller_dev *pcdev;
	struct pse_irq_desc desc;
	unsigned long *notifs;
	unsigned long *notifs_mask;
};

/**
 * pse_to_regulator_notifs - Convert PSE notifications to Regulator
 *			     notifications
 * @notifs: PSE notifications
 *
 * Return: Regulator notifications
 */
static unsigned long pse_to_regulator_notifs(unsigned long notifs)
{
	unsigned long rnotifs = 0;

	if (notifs & ETHTOOL_PSE_EVENT_OVER_CURRENT)
		rnotifs |= REGULATOR_EVENT_OVER_CURRENT;
	if (notifs & ETHTOOL_PSE_EVENT_OVER_TEMP)
		rnotifs |= REGULATOR_EVENT_OVER_TEMP;

	return rnotifs;
}

/**
 * pse_set_config_isr - Set PSE control config according to the PSE
 *			notifications
 * @pcdev: a pointer to the PSE
 * @id: index of the PSE control
 * @notifs: PSE event notifications
 *
 * Return: 0 on success and failure value on error
 */
static int pse_set_config_isr(struct pse_controller_dev *pcdev, int id,
			      unsigned long notifs)
{
	int ret = 0;

	if ((notifs & ETHTOOL_C33_PSE_EVENT_DISCONNECTION) &&
	    ((notifs & ETHTOOL_C33_PSE_EVENT_DETECTION) ||
	     (notifs & ETHTOOL_C33_PSE_EVENT_CLASSIFICATION))) {
		dev_dbg(pcdev->dev,
			"PI %d: error, connection and disconnection reported simultaneously",
			id);
		return -EINVAL;
	}

	if (notifs & ETHTOOL_C33_PSE_EVENT_CLASSIFICATION) {
		struct netlink_ext_ack extack;

		pcdev->pi[id].isr_pd_detected = true;
		/* Powering a PI fails once unregister started, do not try */
		if (pcdev->pi[id].admin_state_enabled &&
		    !pcdev->unregistering) {
			ret = _pse_pi_delivery_power_sw_pw_ctrl(pcdev, id,
								&extack);
			if (ret == -ERANGE)
				ret = 0;
		}
	} else if (notifs & ETHTOOL_C33_PSE_EVENT_DISCONNECTION) {
		if (pcdev->pi[id].admin_state_enabled &&
		    pcdev->pi[id].isr_pd_detected)
			ret = _pse_pi_disable(pcdev, id);
		pcdev->pi[id].isr_pd_detected = false;
	}

	return ret;
}

/**
 * pse_handle_events - Handle the events of the PIs in @notifs_mask
 * @pcdev: a pointer to the PSE controller device
 * @pi_notifs: per-PI notification array
 * @notifs_mask: bitmap of PIs with events (sized for pcdev->nr_lines)
 *
 * Shared by the IRQ and the poll path. Caller must hold pcdev->lock.
 */
static void pse_handle_events(struct pse_controller_dev *pcdev,
			      unsigned long *pi_notifs,
			      unsigned long *notifs_mask)
{
	int i;

	lockdep_assert_held(&pcdev->lock);

	for_each_set_bit(i, notifs_mask, pcdev->nr_lines) {
		unsigned long notifs, rnotifs;
		struct pse_ntf ntf = {};
		int ret;

		/* Do nothing PI not described */
		if (!pcdev->pi[i].rdev)
			continue;

		notifs = pi_notifs[i];
		if (pse_pw_d_is_sw_pw_control(pcdev, pcdev->pi[i].pw_d)) {
			ret = pse_set_config_isr(pcdev, i, notifs);
			if (ret)
				notifs |= ETHTOOL_PSE_EVENT_SW_PW_CONTROL_ERROR;
		}

		/* After pse_set_config_isr(), which can switch the PI */
		pse_led_update(pcdev, i);

		dev_dbg(pcdev->dev,
			"Sending PSE notification EVT 0x%lx\n", notifs);

		ntf.notifs = notifs;
		ntf.id = i;
		kfifo_in_spinlocked(&pcdev->ntf_fifo, &ntf, 1,
				    &pcdev->ntf_fifo_lock);
		schedule_work(&pcdev->ntf_work);

		rnotifs = pse_to_regulator_notifs(notifs);
		regulator_notifier_call_chain(pcdev->pi[i].rdev, rnotifs,
					      NULL);
	}
}

/**
 * pse_isr - IRQ handler for PSE
 * @irq: irq number
 * @data: pointer to user interrupt structure
 *
 * Return: irqreturn_t - status of IRQ
 */
static irqreturn_t pse_isr(int irq, void *data)
{
	struct pse_controller_dev *pcdev;
	struct pse_irq *h = data;
	int ret;

	pcdev = h->pcdev;

	/* Clear notifs mask */
	memset(h->notifs, 0, pcdev->nr_lines * sizeof(*h->notifs));
	bitmap_zero(h->notifs_mask, pcdev->nr_lines);
	mutex_lock(&pcdev->lock);
	ret = h->desc.map_event(irq, pcdev, h->notifs, h->notifs_mask);
	if (ret || bitmap_empty(h->notifs_mask, pcdev->nr_lines)) {
		mutex_unlock(&pcdev->lock);
		return IRQ_NONE;
	}

	pse_handle_events(pcdev, h->notifs, h->notifs_mask);
	mutex_unlock(&pcdev->lock);

	return IRQ_HANDLED;
}

static void pse_poll_worker(struct work_struct *work)
{
	struct pse_poll *poll = container_of(work, struct pse_poll,
					     work.work);
	struct pse_controller_dev *pcdev = poll->pcdev;
	int ret;

	memset(poll->notifs, 0, pcdev->nr_lines * sizeof(*poll->notifs));
	bitmap_zero(poll->notifs_mask, pcdev->nr_lines);
	mutex_lock(&pcdev->lock);
	ret = poll->desc.map_event(0, pcdev, poll->notifs, poll->notifs_mask);
	/* Log only changes, not an error at every poll */
	if (!ret != !poll->err) {
		if (ret)
			dev_err(pcdev->dev, "Failed to poll events: %pe\n",
				ERR_PTR(ret));
		else
			dev_info(pcdev->dev, "Event polling works again\n");
		poll->err = ret;
	}
	if (!ret && !bitmap_empty(poll->notifs_mask, pcdev->nr_lines))
		pse_handle_events(pcdev, poll->notifs, poll->notifs_mask);
	mutex_unlock(&pcdev->lock);

	queue_delayed_work(system_freezable_power_efficient_wq, &poll->work,
			   msecs_to_jiffies(PSE_POLL_INTERVAL_MS));
}

/**
 * devm_pse_irq_helper - Register IRQ based PSE event notifier
 * @pcdev: a pointer to the PSE
 * @irq: the irq value to be passed to request_irq
 * @irq_flags: the flags to be passed to request_irq
 * @d: PSE interrupt description
 *
 * Return: 0 on success, -EBUSY if the controller already has an event
 * source, or another errno on failure
 */
int devm_pse_irq_helper(struct pse_controller_dev *pcdev, int irq,
			int irq_flags, const struct pse_irq_desc *d)
{
	struct device *dev = pcdev->dev;
	size_t irq_name_len;
	struct pse_irq *h;
	char *irq_name;
	int ret;

	if (!d || !d->map_event || !d->name)
		return -EINVAL;

	/* Only one event source per controller */
	if (WARN_ON(pcdev->poll || pcdev->irq))
		return -EBUSY;

	h = devm_kzalloc_obj(dev, *h);
	if (!h)
		return -ENOMEM;

	h->pcdev = pcdev;
	h->desc = *d;

	/* IRQ name len is pcdev dev name + 5 char + irq desc name + 1 */
	irq_name_len = strlen(dev_name(pcdev->dev)) + 5 + strlen(d->name) + 1;
	irq_name = devm_kzalloc(dev, irq_name_len, GFP_KERNEL);
	if (!irq_name)
		return -ENOMEM;

	snprintf(irq_name, irq_name_len, "pse-%s:%s", dev_name(pcdev->dev),
		 d->name);

	h->notifs = devm_kzalloc_objs(dev, *h->notifs, pcdev->nr_lines);
	if (!h->notifs)
		return -ENOMEM;

	h->notifs_mask = devm_bitmap_zalloc(dev, pcdev->nr_lines, GFP_KERNEL);
	if (!h->notifs_mask)
		return -ENOMEM;

	/* pse_isr() can run as soon as the IRQ is enabled, and
	 * pse_pw_d_is_sw_pw_control() reads pcdev->irq.
	 */
	pcdev->irq = irq;
	ret = devm_request_threaded_irq(dev, irq, NULL, pse_isr,
					IRQF_ONESHOT | irq_flags,
					irq_name, h);
	if (ret) {
		pcdev->irq = 0;
		dev_err(pcdev->dev, "Failed to request IRQ %d\n", irq);
		return ret;
	}

	/* With the "disabled" strategy, the IRQ starts software power
	 * control
	 */
	pse_led_sync_sw_pw_control(pcdev);

	return 0;
}
EXPORT_SYMBOL_GPL(devm_pse_irq_helper);

/**
 * devm_pse_poll_helper - Report PSE events by polling
 * @pcdev: a pointer to the PSE controller device
 * @d: PSE event description, the same as for devm_pse_irq_helper().
 *     d->name is not used.
 *
 * For PSE controllers without a usable IRQ. 500 ms after each poll, the
 * core calls d->map_event() again and handles the events like pse_isr()
 * does. Polling pauses during suspend.
 *
 * With the "disabled" budget strategy, the hardware keeps the power
 * control, see pse_pw_d_is_sw_pw_control().
 *
 * Call it after setting pcdev->dev and before
 * devm_pse_controller_register(), which starts the polling.
 *
 * Return: 0 on success, -EBUSY if the controller is already registered
 *	   or already has an event source, or another errno on failure
 */
int devm_pse_poll_helper(struct pse_controller_dev *pcdev,
			 const struct pse_irq_desc *d)
{
	struct pse_poll *poll;

	if (!d || !d->map_event)
		return -EINVAL;

	/* Call this once, and before registering, which sets pcdev->pi */
	if (WARN_ON(pcdev->pi || pcdev->poll || pcdev->irq))
		return -EBUSY;

	poll = devm_kzalloc(pcdev->dev, sizeof(*poll), GFP_KERNEL);
	if (!poll)
		return -ENOMEM;

	poll->pcdev = pcdev;
	poll->desc = *d;
	INIT_DELAYED_WORK(&poll->work, pse_poll_worker);
	pcdev->poll = poll;

	return 0;
}
EXPORT_SYMBOL_GPL(devm_pse_poll_helper);

/* PSE control section */

static void __pse_control_release(struct kref *kref)
{
	struct pse_control *psec = container_of(kref, struct pse_control,
						  refcnt);

	lockdep_assert_held(&pse_list_mutex);

	if (psec->pcdev->pi[psec->id].admin_state_enabled)
		regulator_disable(psec->ps);
	regulator_put(psec->ps);

	module_put(psec->pcdev->owner);

	list_del(&psec->list);
	kfree(psec);
}

static void __pse_control_put_internal(struct pse_control *psec)
{
	lockdep_assert_held(&pse_list_mutex);

	kref_put(&psec->refcnt, __pse_control_release);
}

/**
 * pse_control_put - free the PSE control
 * @psec: PSE control pointer
 */
void pse_control_put(struct pse_control *psec)
{
	if (IS_ERR_OR_NULL(psec))
		return;

	mutex_lock(&pse_list_mutex);
	__pse_control_put_internal(psec);
	mutex_unlock(&pse_list_mutex);
}
EXPORT_SYMBOL_GPL(pse_control_put);

static struct pse_control *
pse_control_get_internal(struct pse_controller_dev *pcdev, unsigned int index,
			 struct phy_device *phydev)
{
	struct pse_control *psec;
	int ret;

	lockdep_assert_held(&pse_list_mutex);

	list_for_each_entry(psec, &pcdev->pse_control_head, list) {
		if (psec->id == index) {
			if (psec->attached_phydev &&
			    psec->attached_phydev != phydev) {
				dev_warn(pcdev->dev,
					 "PI %u shared by several PHYs, not reporting its events\n",
					 index);
				psec->attached_phydev = NULL;
			}

			kref_get(&psec->refcnt);
			return psec;
		}
	}

	psec = kzalloc_obj(*psec);
	if (!psec)
		return ERR_PTR(-ENOMEM);

	if (!try_module_get(pcdev->owner)) {
		ret = -ENODEV;
		goto free_psec;
	}

	/* Initialize admin_state_enabled before the regulator_get. This
	 * aims to have the right value reported in the first is_enabled
	 * call in case of control managed by software.
	 */
	mutex_lock(&pcdev->lock);
	ret = pse_pi_is_hw_enabled(pcdev, index);
	if (ret >= 0) {
		pcdev->pi[index].admin_state_enabled = ret;
		/* The "enabled" LED shows this value only under software
		 * power control. Otherwise it reads the hardware, which did
		 * not change here.
		 */
		if (pse_pw_d_is_sw_pw_control(pcdev, pcdev->pi[index].pw_d))
			pse_led_update(pcdev, index);
	}
	mutex_unlock(&pcdev->lock);
	if (ret < 0)
		goto put_module;

	psec->ps = regulator_get_exclusive(pcdev->dev,
					   rdev_get_name(pcdev->pi[index].rdev));
	if (IS_ERR(psec->ps)) {
		ret = PTR_ERR(psec->ps);
		goto put_module;
	}

	psec->pcdev = pcdev;
	list_add(&psec->list, &pcdev->pse_control_head);
	psec->id = index;
	psec->attached_phydev = phydev;
	kref_init(&psec->refcnt);

	return psec;

put_module:
	module_put(pcdev->owner);
free_psec:
	kfree(psec);

	return ERR_PTR(ret);
}

/**
 * of_pse_match_pi - Find the PSE PI id matching the device node phandle
 * @pcdev: a pointer to the PSE controller device
 * @np: a pointer to the device node
 *
 * Return: id of the PSE PI, -EINVAL if not found
 */
static int of_pse_match_pi(struct pse_controller_dev *pcdev,
			   struct device_node *np)
{
	int i;

	for (i = 0; i < pcdev->nr_lines; i++) {
		if (pcdev->pi[i].np == np)
			return i;
	}

	return -EINVAL;
}

/**
 * psec_id_xlate - translate pse_spec to the PSE line number according
 *		   to the number of pse-cells in case of no pse_pi node
 * @pcdev: a pointer to the PSE controller device
 * @pse_spec: PSE line specifier as found in the device tree
 *
 * Return: 0 if #pse-cells = <0>. Return PSE line number otherwise.
 */
static int psec_id_xlate(struct pse_controller_dev *pcdev,
			 const struct of_phandle_args *pse_spec)
{
	if (!pcdev->of_pse_n_cells)
		return 0;

	if (pcdev->of_pse_n_cells > 1 ||
	    pse_spec->args[0] >= pcdev->nr_lines)
		return -EINVAL;

	return pse_spec->args[0];
}

struct pse_control *of_pse_control_get(struct device_node *node,
				       struct phy_device *phydev)
{
	struct pse_controller_dev *r, *pcdev;
	struct of_phandle_args args;
	struct pse_control *psec;
	int psec_id;
	int ret;

	if (!node)
		return ERR_PTR(-EINVAL);

	ret = of_parse_phandle_with_args(node, "pses", "#pse-cells", 0, &args);
	if (ret)
		return ERR_PTR(ret);

	mutex_lock(&pse_list_mutex);
	pcdev = NULL;
	list_for_each_entry(r, &pse_controller_list, list) {
		if (!r->no_of_pse_pi) {
			ret = of_pse_match_pi(r, args.np);
			if (ret >= 0) {
				pcdev = r;
				psec_id = ret;
				break;
			}
		} else if (args.np == r->dev->of_node) {
			pcdev = r;
			break;
		}
	}

	if (!pcdev) {
		psec = ERR_PTR(-EPROBE_DEFER);
		goto out;
	}

	if (WARN_ON(args.args_count != pcdev->of_pse_n_cells)) {
		psec = ERR_PTR(-EINVAL);
		goto out;
	}

	if (pcdev->no_of_pse_pi) {
		psec_id = psec_id_xlate(pcdev, &args);
		if (psec_id < 0) {
			psec = ERR_PTR(psec_id);
			goto out;
		}
	}

	/* pse_list_mutex also protects the pcdev's pse_control list */
	psec = pse_control_get_internal(pcdev, psec_id, phydev);

out:
	mutex_unlock(&pse_list_mutex);
	of_node_put(args.np);

	return psec;
}
EXPORT_SYMBOL_GPL(of_pse_control_get);

/**
 * pse_get_sw_admin_state - Convert the software admin state to c33 or podl
 *			    admin state value used in the standard
 * @psec: PSE control pointer
 * @admin_state: a pointer to the admin_state structure
 */
static void pse_get_sw_admin_state(struct pse_control *psec,
				   struct pse_admin_state *admin_state)
{
	struct pse_pi *pi = &psec->pcdev->pi[psec->id];

	if (pse_has_podl(psec)) {
		if (pi->admin_state_enabled)
			admin_state->podl_admin_state =
				ETHTOOL_PODL_PSE_ADMIN_STATE_ENABLED;
		else
			admin_state->podl_admin_state =
				ETHTOOL_PODL_PSE_ADMIN_STATE_DISABLED;
	}
	if (pse_has_c33(psec)) {
		if (pi->admin_state_enabled)
			admin_state->c33_admin_state =
				ETHTOOL_C33_PSE_ADMIN_STATE_ENABLED;
		else
			admin_state->c33_admin_state =
				ETHTOOL_C33_PSE_ADMIN_STATE_DISABLED;
	}
}

/**
 * pse_ethtool_get_status - get status of PSE control
 * @psec: PSE control pointer
 * @extack: extack for reporting useful error messages
 * @status: struct to store PSE status
 *
 * Return: 0 on success and failure value on error
 */
int pse_ethtool_get_status(struct pse_control *psec,
			   struct netlink_ext_ack *extack,
			   struct ethtool_pse_control_status *status)
{
	struct pse_admin_state admin_state = {0};
	struct pse_pw_status pw_status = {0};
	const struct pse_controller_ops *ops;
	struct pse_controller_dev *pcdev;
	struct pse_pi *pi;
	int ret;

	pcdev = psec->pcdev;
	ops = pcdev->ops;

	pi = &pcdev->pi[psec->id];
	mutex_lock(&pcdev->lock);
	if (pi->pw_d) {
		status->pw_d_id = pi->pw_d->id;
		if (pse_pw_d_is_sw_pw_control(pcdev, pi->pw_d)) {
			pse_get_sw_admin_state(psec, &admin_state);
		} else {
			ret = ops->pi_get_admin_state(pcdev, psec->id,
						      &admin_state);
			if (ret)
				goto out;
		}
		status->podl_admin_state = admin_state.podl_admin_state;
		status->c33_admin_state = admin_state.c33_admin_state;

		switch (pi->pw_d->budget_eval_strategy) {
		case PSE_BUDGET_EVAL_STRAT_STATIC:
			status->prio_max = pcdev->nr_lines - 1;
			status->prio = pi->prio;
			break;
		case PSE_BUDGET_EVAL_STRAT_DYNAMIC:
			status->prio_max = pcdev->pis_prio_max;
			if (ops->pi_get_prio) {
				ret = ops->pi_get_prio(pcdev, psec->id);
				if (ret < 0)
					goto out;

				status->prio = ret;
			}
			break;
		default:
			break;
		}
	}

	ret = ops->pi_get_pw_status(pcdev, psec->id, &pw_status);
	if (ret)
		goto out;
	status->podl_pw_status = pw_status.podl_pw_status;
	status->c33_pw_status = pw_status.c33_pw_status;

	if (ops->pi_get_ext_state) {
		struct pse_ext_state_info ext_state_info = {0};

		ret = ops->pi_get_ext_state(pcdev, psec->id,
					    &ext_state_info);
		if (ret)
			goto out;

		memcpy(&status->c33_ext_state_info,
		       &ext_state_info.c33_ext_state_info,
		       sizeof(status->c33_ext_state_info));
	}

	if (ops->pi_get_pw_class) {
		ret = ops->pi_get_pw_class(pcdev, psec->id);
		if (ret < 0)
			goto out;

		status->c33_pw_class = ret;
	}

	if (ops->pi_get_actual_pw) {
		ret = ops->pi_get_actual_pw(pcdev, psec->id);
		if (ret < 0)
			goto out;

		status->c33_actual_pw = ret;
	}

	if (ops->pi_get_pw_limit) {
		ret = ops->pi_get_pw_limit(pcdev, psec->id);
		if (ret < 0)
			goto out;

		status->c33_avail_pw_limit = ret;
	}

	if (ops->pi_get_pw_limit_ranges) {
		struct pse_pw_limit_ranges pw_limit_ranges = {0};

		ret = ops->pi_get_pw_limit_ranges(pcdev, psec->id,
						  &pw_limit_ranges);
		if (ret < 0)
			goto out;

		status->c33_pw_limit_ranges =
			pw_limit_ranges.c33_pw_limit_ranges;
		status->c33_pw_limit_nb_ranges = ret;
	}
out:
	mutex_unlock(&psec->pcdev->lock);
	return ret;
}
EXPORT_SYMBOL_GPL(pse_ethtool_get_status);

static int pse_ethtool_c33_set_config(struct pse_control *psec,
				      const struct pse_control_config *config)
{
	int err = 0;

	/* Look at admin_state_enabled status to not call regulator_enable
	 * or regulator_disable twice creating a regulator counter mismatch
	 */
	switch (config->c33_admin_control) {
	case ETHTOOL_C33_PSE_ADMIN_STATE_ENABLED:
		/* We could have mismatch between admin_state_enabled and
		 * state reported by regulator_is_enabled. This can occur when
		 * the PI is forcibly turn off by the controller. Call
		 * regulator_disable on that case to fix the counters state.
		 */
		if (psec->pcdev->pi[psec->id].admin_state_enabled &&
		    !regulator_is_enabled(psec->ps)) {
			err = regulator_disable(psec->ps);
			if (err)
				break;
		}
		if (!psec->pcdev->pi[psec->id].admin_state_enabled)
			err = regulator_enable(psec->ps);
		break;
	case ETHTOOL_C33_PSE_ADMIN_STATE_DISABLED:
		if (psec->pcdev->pi[psec->id].admin_state_enabled)
			err = regulator_disable(psec->ps);
		break;
	default:
		err = -EOPNOTSUPP;
	}

	return err;
}

static int pse_ethtool_podl_set_config(struct pse_control *psec,
				       const struct pse_control_config *config)
{
	int err = 0;

	/* Look at admin_state_enabled status to not call regulator_enable
	 * or regulator_disable twice creating a regulator counter mismatch
	 */
	switch (config->podl_admin_control) {
	case ETHTOOL_PODL_PSE_ADMIN_STATE_ENABLED:
		if (!psec->pcdev->pi[psec->id].admin_state_enabled)
			err = regulator_enable(psec->ps);
		break;
	case ETHTOOL_PODL_PSE_ADMIN_STATE_DISABLED:
		if (psec->pcdev->pi[psec->id].admin_state_enabled)
			err = regulator_disable(psec->ps);
		break;
	default:
		err = -EOPNOTSUPP;
	}

	return err;
}

/**
 * pse_ethtool_set_config - set PSE control configuration
 * @psec: PSE control pointer
 * @extack: extack for reporting useful error messages
 * @config: Configuration of the test to run
 *
 * Return: 0 on success and failure value on error
 */
int pse_ethtool_set_config(struct pse_control *psec,
			   struct netlink_ext_ack *extack,
			   const struct pse_control_config *config)
{
	int err = 0;

	if (pse_has_c33(psec) && config->c33_admin_control) {
		err = pse_ethtool_c33_set_config(psec, config);
		if (err)
			return err;
	}

	if (pse_has_podl(psec) && config->podl_admin_control)
		err = pse_ethtool_podl_set_config(psec, config);

	return err;
}
EXPORT_SYMBOL_GPL(pse_ethtool_set_config);

/**
 * pse_pi_update_pw_budget - Update PSE power budget allocated with new
 *			     power in mW
 * @pcdev: a pointer to the PSE controller device
 * @id: index of the PSE PI
 * @pw_req: power requested
 * @updated: set to true if the budget was changed
 * @extack: extack for reporting useful error messages
 *
 * Return: Power allocated before the update, or a negative error code.
 *	   0 is also returned when the budget was not changed, so callers
 *	   check @updated before they roll back.
 */
static int pse_pi_update_pw_budget(struct pse_controller_dev *pcdev, int id,
				   const unsigned int pw_req, bool *updated,
				   struct netlink_ext_ack *extack)
{
	struct pse_pi *pi = &pcdev->pi[id];
	int previous_pw_allocated;
	int pw_diff, ret = 0;

	*updated = false;

	/* We don't want pw_allocated_mW value change in the middle of an
	 * power budget update
	 */
	mutex_lock(&pcdev->lock);
	/* Only a PI under software power control that is enabled and has a
	 * PD detected gets a budget. Check this here, as the event handler
	 * changes it under the same lock.
	 */
	if (!pse_pw_d_is_sw_pw_control(pcdev, pi->pw_d) ||
	    !pi->admin_state_enabled || !pi->isr_pd_detected)
		goto out;

	previous_pw_allocated = pi->pw_allocated_mW;
	pw_diff = pw_req - previous_pw_allocated;
	if (!pw_diff) {
		goto out;
	} else if (pw_diff > 0) {
		ret = regulator_request_power_budget(pi->rdev->supply, pw_diff);
		if (ret) {
			NL_SET_ERR_MSG_FMT(extack,
					   "PI %d: not enough power budget available",
					   id);
			goto out;
		}

	} else {
		regulator_free_power_budget(pi->rdev->supply, -pw_diff);
	}
	pi->pw_allocated_mW = pw_req;
	*updated = true;
	ret = previous_pw_allocated;

out:
	mutex_unlock(&pcdev->lock);
	return ret;
}

/**
 * pse_ethtool_set_pw_limit - set PSE control power limit
 * @psec: PSE control pointer
 * @extack: extack for reporting useful error messages
 * @pw_limit: power limit value in mW
 *
 * Return: 0 on success and failure value on error
 */
int pse_ethtool_set_pw_limit(struct pse_control *psec,
			     struct netlink_ext_ack *extack,
			     const unsigned int pw_limit)
{
	int uA, ret, previous_pw_allocated = 0;
	bool updated;

	if (pw_limit > MAX_PI_PW)
		return -ERANGE;

	ret = regulator_get_voltage(psec->ps);
	if (!ret) {
		NL_SET_ERR_MSG(extack,
			       "Can't calculate the current, PSE voltage read is 0");
		return -ERANGE;
	}
	if (ret < 0) {
		NL_SET_ERR_MSG(extack,
			       "Error reading PSE voltage");
		return ret;
	}
	uA = pse_to_uA(pw_limit, ret);

	/* Update power budget only in software power control case and
	 * if the PI is enabled and has a PD detected.
	 */
	ret = pse_pi_update_pw_budget(psec->pcdev, psec->id, pw_limit,
				      &updated, extack);
	if (ret < 0)
		return ret;
	previous_pw_allocated = ret;

	ret = regulator_set_current_limit(psec->ps, 0, uA);
	if (ret < 0 && updated) {
		pse_pi_update_pw_budget(psec->pcdev, psec->id,
					previous_pw_allocated, &updated,
					extack);
	}

	return ret;
}
EXPORT_SYMBOL_GPL(pse_ethtool_set_pw_limit);

/**
 * pse_ethtool_set_prio - Set PSE PI priority according to the budget
 *			  evaluation strategy
 * @psec: PSE control pointer
 * @extack: extack for reporting useful error messages
 * @prio: priovity value
 *
 * Return: 0 on success and failure value on error
 */
int pse_ethtool_set_prio(struct pse_control *psec,
			 struct netlink_ext_ack *extack,
			 unsigned int prio)
{
	struct pse_controller_dev *pcdev = psec->pcdev;
	const struct pse_controller_ops *ops;
	int ret = 0;

	/* We don't want priority change in the middle of an
	 * enable/disable call or a priority mode change
	 */
	mutex_lock(&pcdev->lock);
	if (!pcdev->pi[psec->id].pw_d) {
		NL_SET_ERR_MSG(extack, "no power domain attached");
		ret = -EOPNOTSUPP;
		goto out;
	}

	switch (pcdev->pi[psec->id].pw_d->budget_eval_strategy) {
	case PSE_BUDGET_EVAL_STRAT_STATIC:
		if (prio >= pcdev->nr_lines) {
			NL_SET_ERR_MSG_FMT(extack,
					   "priority %d exceed priority max %d",
					   prio, pcdev->nr_lines);
			ret = -ERANGE;
			goto out;
		}

		pcdev->pi[psec->id].prio = prio;
		pse_pw_d_retry_power_delivery(pcdev, pcdev->pi[psec->id].pw_d);
		break;

	case PSE_BUDGET_EVAL_STRAT_DYNAMIC:
		ops = psec->pcdev->ops;
		if (!ops->pi_set_prio) {
			NL_SET_ERR_MSG(extack,
				       "pse driver does not support setting port priority");
			ret = -EOPNOTSUPP;
			goto out;
		}

		if (prio > pcdev->pis_prio_max) {
			NL_SET_ERR_MSG_FMT(extack,
					   "priority %d exceed priority max %d",
					   prio, pcdev->pis_prio_max);
			ret = -ERANGE;
			goto out;
		}

		ret = ops->pi_set_prio(pcdev, psec->id, prio);
		break;

	default:
		ret = -EOPNOTSUPP;
	}

out:
	mutex_unlock(&pcdev->lock);
	return ret;
}
EXPORT_SYMBOL_GPL(pse_ethtool_set_prio);

bool pse_has_podl(struct pse_control *psec)
{
	return psec->pcdev->types & ETHTOOL_PSE_PODL;
}
EXPORT_SYMBOL_GPL(pse_has_podl);

bool pse_has_c33(struct pse_control *psec)
{
	return psec->pcdev->types & ETHTOOL_PSE_C33;
}
EXPORT_SYMBOL_GPL(pse_has_c33);

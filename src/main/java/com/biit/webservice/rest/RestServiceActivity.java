package com.biit.webservice.rest;

import com.biit.usermanager.security.IActivity;

/**
 * Activities are used for authorization system to define what a user can do and cannot do. The string for each activity
 * must be unique.
 */
public enum RestServiceActivity implements IActivity {

	USE_WEB_SERVICE("WebServices");

	private String tag;

	RestServiceActivity(String tag) {
		this.tag = tag;
	}

	@Override
	public String getTag() {
		return tag;
	}
	
	public static IActivity getByName(String name) {
		for (RestServiceActivity activity : RestServiceActivity.values()) {
			if (activity.name().equalsIgnoreCase(name)) {
				return activity;
			}
		}
		return null;
	}
}

package com.chat.realtime.attacklab;

import org.springframework.context.annotation.Profile;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/** Enabled by the attack-lab profile, and never when prod is also active. */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@Profile("attack-lab & !prod")
public @interface AttackLabOnly {
}

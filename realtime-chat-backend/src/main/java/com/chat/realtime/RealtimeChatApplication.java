package com.chat.realtime;

import com.chat.realtime.config.DatabaseUrls;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class RealtimeChatApplication {

	public static void main(String[] args) {
		DatabaseUrls.toSpringProperties(System.getenv("DATABASE_URL")).forEach(System::setProperty);
		SpringApplication.run(RealtimeChatApplication.class, args);
	}

}

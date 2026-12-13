package com.chat.realtime.controller;

import com.chat.realtime.dto.MediaFileDto;
import com.chat.realtime.model.User;
import com.chat.realtime.repository.UserRepository;
import com.chat.realtime.service.FileService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.security.Principal;
import java.util.UUID;

@RestController
@RequestMapping("/api/files")
@RequiredArgsConstructor
@Slf4j
public class FileController {

    private final FileService fileService;
    private final UserRepository userRepository;

    @PostMapping(value = "/upload", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<MediaFileDto> uploadFile(
            @RequestParam("file") MultipartFile file,
            @RequestParam("recipientId") Long recipientId,
            @RequestParam(value = "fileType", defaultValue = "FILE") String fileType,
            @RequestParam(value = "originalFileName", required = false) String originalFileName,
            Principal principal) {

        User uploader = requireUser(principal);

        log.info("Encrypted file upload from uploaderId={} to recipientId={}",
                uploader.getId(), recipientId);

        MediaFileDto result = fileService.uploadFile(
                uploader.getId(),
                recipientId,
                fileType,
                originalFileName,
                file
        );

        return ResponseEntity.status(HttpStatus.CREATED).body(result);
    }

    @GetMapping("/{id}/metadata")
    public ResponseEntity<MediaFileDto> getMetadata(
            @PathVariable("id") UUID id,
            Principal principal) {
        User user = requireUser(principal);
        return ResponseEntity.ok(fileService.getMediaMetadata(id, user.getId()));
    }

    @GetMapping("/{id}/download")
    public ResponseEntity<Resource> downloadCiphertext(
            @PathVariable("id") UUID id,
            Principal principal) {
        User user = requireUser(principal);
        MediaFileDto metadata = fileService.getMediaMetadata(id, user.getId());
        Resource resource = fileService.loadFileResource(id, user.getId());

        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + id + ".enc\"")
                .header("X-Original-Filename", metadata.getOriginalFileName())
                .header("X-File-Type", metadata.getFileType())
                .body(resource);
    }

    private User requireUser(Principal principal) {
        if (principal == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authentication required");
        }
        return userRepository.findByUsername(principal.getName())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "User not found"));
    }
}
